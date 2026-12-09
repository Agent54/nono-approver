#!/usr/bin/env node
// Answers nono approval webhooks (protocol v1) from a web page.
//
// Desktop (the default): nono talks to a Unix socket in a directory the
// sandbox cannot write, so a sandboxed process cannot replace the endpoint.
// The page runs on loopback and every call needs a per-start token.
//
// Shared service (opt-in, see README): one approver for a proxy and many
// sandboxed containers. Each client calls its own webhook URL with its own
// secret (/hook/<client>/<secret>); only configured proxy clients may name the
// workload a network request came from. Network rules use nono's
// allow_domain/deny_domain syntax and export as a nono profile fragment.
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { execFile } from "node:child_process";

const env = process.env;
const CLIENT_NAME = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_BODY = 1024 * 1024;
const MAX_PENDING = 200;
const MAX_ACTIVITY = 300;
const MAX_UI_CLIENTS = 20;
const HISTORY_LIMIT = 100;
const HEARTBEAT_MS = 25_000;

const fail = (message) => {
  console.error(`nono-approver: ${message}`);
  process.exit(1);
};

const parseListen = (value, name) => {
  const match = /^(\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(String(value).trim());
  if (!match || Number(match[2]) > 65535) fail(`${name} must be host:port (got ${JSON.stringify(value)})`);
  return { host: match[1].replace(/^\[|\]$/g, ""), port: Number(match[2]), hostHeader: `${match[1]}:${match[2]}` };
};

const splitList = (value) =>
  String(value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

const policyOf = (value, name) => {
  if (!["ask", "allow", "deny"].includes(value)) fail(`${name} must be ask, allow or deny`);
  return value;
};

const STATE_DIR = env.NONO_APPROVER_STATE_DIR ?? path.join(os.homedir(), ".local/state/nono-approver");
const RULES_PATH = path.join(STATE_DIR, "rules.json");
const SOCKET_PATH =
  env.NONO_APPROVER_SOCKET === "off" ? null : env.NONO_APPROVER_SOCKET || path.join(STATE_DIR, "approval.sock");
const UI = parseListen(env.NONO_APPROVER_UI_LISTEN ?? `127.0.0.1:${Number(env.NONO_APPROVER_PORT ?? 7377)}`, "NONO_APPROVER_UI_LISTEN");
const WEBHOOK = env.NONO_APPROVER_WEBHOOK_LISTEN
  ? parseListen(env.NONO_APPROVER_WEBHOOK_LISTEN, "NONO_APPROVER_WEBHOOK_LISTEN")
  : null;
const UI_AUTH = env.NONO_APPROVER_UI_AUTH ?? "token";
if (!["token", "none"].includes(UI_AUTH)) fail("NONO_APPROVER_UI_AUTH must be token or none");
const TOKEN = UI_AUTH === "token" ? (env.NONO_APPROVER_TOKEN ?? crypto.randomBytes(16).toString("hex")) : null;
const PUBLIC_URL = (() => {
  if (!env.NONO_APPROVER_PUBLIC_URL) return null;
  try {
    const url = new URL(env.NONO_APPROVER_PUBLIC_URL);
    if (!["http:", "https:"].includes(url.protocol) || url.pathname !== "/" || url.search || url.username) throw new Error();
    return url;
  } catch {
    return fail("NONO_APPROVER_PUBLIC_URL must be an http(s) origin");
  }
})();
const DEFAULT_POLICY = policyOf(env.NONO_APPROVER_DEFAULT ?? "ask", "NONO_APPROVER_DEFAULT");
const DEFAULT_NETWORK = policyOf(env.NONO_APPROVER_DEFAULT_NETWORK ?? DEFAULT_POLICY, "NONO_APPROVER_DEFAULT_NETWORK");
const ALWAYS_REPLY = env.NONO_APPROVER_ALWAYS_REPLY ?? "session";
if (!["session", "once"].includes(ALWAYS_REPLY)) fail("NONO_APPROVER_ALWAYS_REPLY must be session or once");
const REVIEW_PROFILE = env.NONO_APPROVER_REVIEW_PROFILE ?? "";
const PATH_APPROVAL = (env.NONO_APPROVER_PATH_APPROVAL ?? "on") !== "off";
const NOTIFY = (env.NONO_APPROVER_NOTIFY ?? "auto") !== "off";

/** client name -> sha256 of its secret */
const CLIENTS = new Map();
for (const entry of splitList(env.NONO_APPROVER_CLIENTS)) {
  const index = entry.indexOf(":");
  const name = index > 0 ? entry.slice(0, index) : "";
  const secret = index > 0 ? entry.slice(index + 1) : "";
  if (!CLIENT_NAME.test(name)) fail("NONO_APPROVER_CLIENTS entries must be name:secret (name: A-Z a-z 0-9 . _ -)");
  if (secret.length < 16 || /[^A-Za-z0-9._~-]/.test(secret)) {
    fail(`client ${name} needs a URL-safe secret of at least 16 characters`);
  }
  if (CLIENTS.has(name)) fail(`duplicate client ${name} in NONO_APPROVER_CLIENTS`);
  CLIENTS.set(name, crypto.createHash("sha256").update(secret).digest());
}
/** client name -> its own Unix socket. The socket a request arrives on is its identity. */
const CLIENT_SOCKETS = new Map();
for (const entry of splitList(env.NONO_APPROVER_SOCKETS)) {
  const index = entry.indexOf("=");
  const name = index > 0 ? entry.slice(0, index) : "";
  const socketPath = index > 0 ? entry.slice(index + 1) : "";
  if (!CLIENT_NAME.test(name) || !path.isAbsolute(socketPath)) {
    fail("NONO_APPROVER_SOCKETS entries must be name=/absolute/path.sock");
  }
  if (CLIENT_SOCKETS.has(name) || CLIENTS.has(name)) fail(`client ${name} is configured twice`);
  CLIENT_SOCKETS.set(name, socketPath);
}
const KNOWN_CLIENTS = new Set([...CLIENTS.keys(), ...CLIENT_SOCKETS.keys()]);
const PROXY_CLIENTS = new Set(splitList(env.NONO_APPROVER_PROXY_CLIENTS));
for (const name of PROXY_CLIENTS) {
  if (!KNOWN_CLIENTS.has(name)) fail(`proxy client ${name} is not in NONO_APPROVER_CLIENTS or NONO_APPROVER_SOCKETS`);
}
if (WEBHOOK && CLIENTS.size === 0) fail("NONO_APPROVER_WEBHOOK_LISTEN needs NONO_APPROVER_CLIENTS");
if (!SOCKET_PATH && !WEBHOOK && CLIENT_SOCKETS.size === 0) {
  fail("no webhook listener: set NONO_APPROVER_SOCKET, NONO_APPROVER_SOCKETS or NONO_APPROVER_WEBHOOK_LISTEN");
}

// What the page may send, and what nono receives for it. Session answers use
// nono's session decisions so nono also stops asking. "Always" answers are
// saved here; NONO_APPROVER_ALWAYS_REPLY=once keeps nono asking so that
// editing or removing a rule applies to the very next request.
const ANSWERS = {
  granted: { nono: "granted", allow: true, scope: "once" },
  denied: { nono: "denied", allow: false, scope: "once" },
  allow_session: { nono: "allow_session", allow: true, scope: "session" },
  deny_session: { nono: "deny_session", allow: false, scope: "session" },
  allow_always: { nono: ALWAYS_REPLY === "once" ? "granted" : "allow_session", allow: true, scope: "always" },
  deny_always: { nono: ALWAYS_REPLY === "once" ? "denied" : "deny_session", allow: false, scope: "always" },
};

/** @type {Map<string, any>} */
const pending = new Map();
const history = [];
const clients = new Set();
/** session id + key -> allow */
const sessionRules = new Map();
/** key -> { allow, summary, client, createdAt } for non-network requests */
const exactRules = new Map();
/** Ordered nono-style domain rules: { id, client, action, domain, createdAt, updatedAt? } */
let networkRules = [];
let nextRuleId = 1;
/** client|method path -> incoming request record (reported by proxy clients) */
const activity = new Map();

// --- nono domain patterns -----------------------------------------------------

const normalizeHost = (host) => String(host ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");

const isIpv4 = (host) => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) && host.split(".").every((part) => Number(part) <= 255);
const isIpv6 = (host) => host.includes(":") && /^[0-9a-f:.]+$/.test(host);

const privateIpv4 = (host) => {
  const [a, b] = host.split(".").map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
};

/** Loopback, private, CGNAT and link-local destinations. Catch-all rules never cover them. */
const isPrivateHost = (rawHost) => {
  const host = normalizeHost(rawHost);
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (isIpv4(host)) return privateIpv4(host);
  if (isIpv6(host)) {
    if (host === "::1" || host === "::") return true;
    if (host.startsWith("::ffff:")) return isIpv4(host.slice(7)) && privateIpv4(host.slice(7));
    return /^f[cd][0-9a-f]{0,2}:/.test(host) || /^fe[89ab][0-9a-f]?:/.test(host);
  }
  return false;
};

/**
 * nono's allow_domain/deny_domain syntax: `*`, a leading `*.` (one or more
 * labels, not the apex), or `*` as a whole label elsewhere (exactly one label).
 * Partial-label wildcards and `*.` combined with another `*` are rejected.
 */
const validDomainPattern = (raw) => {
  const pattern = normalizeHost(raw);
  if (pattern === "*") return pattern;
  if (!pattern || pattern.length > 253) return null;
  if (isIpv4(pattern) || isIpv6(pattern)) return pattern;
  const labels = pattern.split(".");
  const leading = labels[0] === "*";
  if (leading && labels.length < 2) return null;
  for (const [index, label] of labels.entries()) {
    if (label === "*") {
      if (leading && index > 0) return null;
      continue;
    }
    if (!/^[a-z0-9_-]{1,63}$/.test(label)) return null;
  }
  return pattern;
};

const domainMatches = (pattern, host) => {
  if (pattern === "*") return true;
  if (!pattern.includes("*")) return pattern === host;
  const want = pattern.split(".");
  const got = host.split(".");
  if (want[0] === "*") {
    const suffix = want.slice(1);
    if (got.length <= suffix.length) return false;
    return suffix.every((label, index) => label === got[got.length - suffix.length + index]);
  }
  return want.length === got.length && want.every((label, index) => label === "*" || label === got[index]);
};

/** The network rule that decides `host` for `client`; deny rules win, as in nono. */
const networkRuleFor = (client, rawHost) => {
  const host = normalizeHost(rawHost);
  const guarded = isPrivateHost(host);
  const applies = (rule) =>
    (rule.client === "*" || rule.client === client) &&
    !(guarded && rule.domain.includes("*")) &&
    domainMatches(rule.domain, host);
  return networkRules.find((rule) => rule.action === "deny" && applies(rule)) ??
    networkRules.find((rule) => rule.action === "allow" && applies(rule));
};

// --- persistence ---------------------------------------------------------------

const addNetworkRule = ({ client, action, domain }) => {
  const rule = {
    id: nextRuleId++,
    client,
    action: action === "deny" ? "deny" : "allow",
    domain,
    createdAt: Date.now(),
  };
  networkRules = networkRules.filter(
    (other) => !(other.client === rule.client && other.domain === rule.domain),
  );
  networkRules.push(rule);
  return rule;
};

const loadRules = () => {
  let data;
  try {
    data = JSON.parse(fs.readFileSync(RULES_PATH, "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") console.error(`could not read ${RULES_PATH}: ${error.message}; starting without rules`);
    return;
  }
  if (data?.version === 2) {
    for (const rule of data.network ?? []) {
      const domain = validDomainPattern(rule.domain);
      const client = rule.client === "*" || CLIENT_NAME.test(rule.client ?? "") ? rule.client : null;
      if (!domain || !client) continue;
      networkRules.push({ ...rule, id: nextRuleId++, client, domain, action: rule.action === "deny" ? "deny" : "allow" });
    }
    for (const [key, rule] of Object.entries(data.exact ?? {})) exactRules.set(key, rule);
    return;
  }
  // Version 1: { "<type>|...": { allow, summary, createdAt } }, no clients.
  for (const [key, rule] of Object.entries(data ?? {})) {
    if (key.startsWith("network|")) {
      const domain = validDomainPattern(key.split("|")[1]);
      if (domain) addNetworkRule({ client: "*", action: rule.allow ? "allow" : "deny", domain });
    } else {
      exactRules.set(`|${key}`, { ...rule, client: "" });
    }
  }
};

const saveRules = () => {
  const tmp = `${RULES_PATH}.tmp`;
  const data = { version: 2, network: networkRules, exact: Object.fromEntries(exactRules) };
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, RULES_PATH);
};

/** Network rules for `client` (and all clients) as a nono profile fragment. */
const exportProfile = (client) => {
  const rules = networkRules.filter((rule) => rule.client === "*" || !client || rule.client === client);
  const domains = (action) => [...new Set(rules.filter((rule) => rule.action === action).map((rule) => rule.domain))];
  return { network: { allow_domain: domains("allow"), deny_domain: domains("deny") } };
};

/** Merge allow_domain/deny_domain host entries of a nono profile. Endpoint-scoped entries are skipped. */
const importProfile = (client, profile) => {
  const added = [];
  const skipped = [];
  for (const [field, action] of [["allow_domain", "allow"], ["deny_domain", "deny"]]) {
    for (const entry of profile?.network?.[field] ?? []) {
      const raw = typeof entry === "string" ? entry : entry?.domain;
      const scoped = typeof entry === "object" && (entry.endpoints || entry.endpoint_policy);
      const domain = !scoped && typeof raw === "string" && !raw.includes("/") ? validDomainPattern(raw) : null;
      if (!domain) {
        skipped.push(typeof entry === "string" ? entry : JSON.stringify(entry));
        continue;
      }
      added.push(addNetworkRule({ client, action, domain }).domain);
    }
  }
  return { added, skipped };
};

// --- requests ------------------------------------------------------------------

const describe = (request) => {
  switch (request.capability_type) {
    case "network":
      return `Network ${request.host}:${request.port}`;
    case "command":
      return `Command ${[request.command, ...(request.args ?? [])].join(" ")}`;
    case "endpoint":
      return `Endpoint ${request.method} ${request.upstream}${request.path}`;
    case "capability":
      return `File ${request.access} ${request.path}`;
    case "unix_socket":
      return `Unix socket ${request.op} ${request.path}`;
    case "denied_paths_review": {
      const count = (request.items ?? []).length;
      const running = request.live ? " (still running)" : "";
      return `Review ${count} denied item${count === 1 ? "" : "s"} from ${request.command ?? "?"}${running}`;
    }
    case "restart_offer":
      return `Profile ${request.profile ?? "?"} changed — restart ${request.command ?? "the command"} to apply it`;
    default:
      return `${request.capability_type ?? "unknown"} ${JSON.stringify(request)}`;
  }
};

const isReview = (request) => request.capability_type === "denied_paths_review";
const isRestartOffer = (request) => request.capability_type === "restart_offer";

/// Recent one-time answers by key, so a card that asks again for the same
/// target right after can say why ("Allow once" covers one connection).
const ONCE_REPEAT_WINDOW_MS = 60_000;
/** @type {Map<string, {answer: string, at: number}>} */
const onceAnswers = new Map();

// The scope one answer covers, per client. Endpoint answers follow nono's own
// cache key, so a rule covers the matched rule label rather than one exact path.
const keyOf = (request, client) => {
  const scope = (() => {
    switch (request.capability_type) {
      case "network":
        return `network|${normalizeHost(request.host)}|${request.port}`;
      case "command":
        return `command|${request.caller}|${request.command}|${JSON.stringify(request.args ?? [])}`;
      case "endpoint":
        return `endpoint|${request.route_id}|${request.upstream}|${request.credential_route}|${request.rule_label}|${request.operation}`;
      case "capability":
        return `capability|${request.path}|${request.access}`;
      case "unix_socket":
        return `unix_socket|${request.path}|${request.op}`;
      case "denied_paths_review":
      case "restart_offer":
        // Each review or restart offer is answered on its own.
        return `${request.capability_type}|${request.request_id}`;
      default:
        return `other|${JSON.stringify(request)}`;
    }
  })();
  return `${client}|${scope}`;
};

const publicItem = ({ res, ...item }) => item;

const snapshot = () => ({
  pending: [...pending.values()].map(publicItem),
  history,
  rules: [...exactRules.entries()].map(([key, rule]) => ({ key, ...rule })),
  networkRules,
  activity: [...activity.values()].reverse(),
  config: {
    auth: UI_AUTH,
    defaultPolicy: DEFAULT_POLICY,
    defaultNetwork: DEFAULT_NETWORK,
    alwaysReply: ALWAYS_REPLY,
    pathApproval: PATH_APPROVAL,
    clients: [...KNOWN_CLIENTS].filter((name) => !PROXY_CLIENTS.has(name)),
  },
});

let broadcastQueued = false;
const broadcast = () => {
  if (broadcastQueued) return;
  broadcastQueued = true;
  queueMicrotask(() => {
    broadcastQueued = false;
    const data = `data: ${JSON.stringify(snapshot())}\n\n`;
    for (const client of clients) client.write(data);
  });
};

const remember = (item, decision, auto = false) => {
  history.unshift({
    id: item.id,
    client: item.client,
    summary: item.summary,
    reason: item.request.reason ?? null,
    decision,
    auto,
    decidedAt: Date.now(),
  });
  history.length = Math.min(history.length, HISTORY_LIMIT);
};

const replyJson = (res, payload) => {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(200, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
};

const label = (client) => (client ? `[${client}] ` : "");

const settle = (id, answer, auto = false, extra = {}) => {
  const item = pending.get(id);
  if (item === undefined) return false;
  pending.delete(id);
  replyJson(item.res, { decision: ANSWERS[answer]?.nono ?? answer, ...extra });
  remember(item, extra.path_approval ? `${answer} + ask per path` : answer, auto);
  console.log(`${auto ? "auto " : ""}${answer}: ${label(item.client)}${item.summary}`);
  return true;
};

/// "Allow, then ask per path": nono saves the host with a per-path approval
/// policy (from the next run). Only for HTTPS network requests.
const PATH_APPROVAL_SCOPES = new Set(["first_segment", "two_segments", "exact_path"]);
const pathApprovalAllowed = (request) =>
  PATH_APPROVAL && request.capability_type === "network" && Number(request.port) === 443;

/** A standing answer (session, saved rule or default policy) for a request, if any. */
const standingAnswer = (request, client, key) => {
  const sessionAllow = sessionRules.get(`${request.session_id ?? ""}|${key}`);
  if (sessionAllow !== undefined) return { answer: sessionAllow ? "allow_session" : "deny_session" };
  if (request.capability_type === "network") {
    const rule = networkRuleFor(client, request.host);
    if (rule) return { answer: rule.action === "allow" ? "allow_always" : "deny_always" };
  } else {
    const rule = exactRules.get(key);
    if (rule !== undefined) return { answer: rule.allow ? "allow_always" : "deny_always" };
  }
  if (isReview(request) || isRestartOffer(request)) return undefined;
  const policy = request.capability_type === "network" ? DEFAULT_NETWORK : DEFAULT_POLICY;
  if (policy === "allow") return { answer: "granted", note: "default allow" };
  if (policy === "deny") return { answer: "denied", note: "default deny" };
  return undefined;
};

const REVIEW_DECISIONS = new Set(["grant", "deny", "suppress"]);
const REVIEW_GRANTS = new Set(["allow", "read", "write"]);

/** Profile a review's grants are saved to, so grants only extend the client's own profile. */
const reviewProfile = (item) => {
  if (!REVIEW_PROFILE) return {};
  if (REVIEW_PROFILE.includes("{client}") && !item.client) return {};
  return {
    profile_name: REVIEW_PROFILE.replaceAll("{client}", item.client).replaceAll("{profile}", item.request.profile ?? ""),
  };
};

/// Answer a denied-paths review with one decision per item. Items the page
/// does not send are denied by nono.
const review = (id, body) => {
  const item = pending.get(id);
  if (item === undefined || !isReview(item.request) || !Array.isArray(body.decisions)) return false;
  const known = new Set((item.request.items ?? []).map((entry) => String(entry.id)));
  const decisions = [];
  for (const entry of body.decisions) {
    const itemId = String(entry?.id ?? "");
    if (!known.has(itemId) || !REVIEW_DECISIONS.has(entry.decision)) continue;
    const decision = { id: itemId, decision: entry.decision };
    if (entry.decision === "grant" && REVIEW_GRANTS.has(entry.grant)) decision.grant = entry.grant;
    decisions.push(decision);
  }
  pending.delete(id);
  replyJson(item.res, {
    decisions,
    confirm_policy_overrides: body.confirm_policy_overrides === true,
    ...reviewProfile(item),
  });
  const count = (name) => decisions.filter((d) => d.decision === name).length;
  remember(item, `reviewed: ${count("grant")} granted, ${count("suppress")} suppressed, ${item.request.items.length - count("grant") - count("suppress")} denied`);
  console.log(`reviewed: ${label(item.client)}${item.summary}`);
  broadcast();
  return true;
};

/** Settle every pending request a new rule or session answer now covers. */
const settleCovered = () => {
  for (const other of [...pending.values()]) {
    if (isReview(other.request) || isRestartOffer(other.request)) continue;
    const standing = standingAnswer(other.request, other.client, other.key);
    if (standing !== undefined && !standing.note) settle(other.id, standing.answer, true);
  }
};

const decide = (id, answer, body) => {
  const item = pending.get(id);
  const spec = ANSWERS[answer];
  if (item === undefined || spec === undefined || isReview(item.request)) return "unknown request";
  if (body.path_approval !== undefined) {
    // Allow this connection once; nono saves the per-path policy.
    if (answer !== "granted" || !PATH_APPROVAL_SCOPES.has(body.path_approval) || !pathApprovalAllowed(item.request)) {
      return "path approval is not available for this request";
    }
    settle(id, answer, false, { path_approval: body.path_approval });
    broadcast();
    return null;
  }
  if (isRestartOffer(item.request)) {
    // Restart now or not now; never a standing rule.
    if (spec.scope !== "once") return "restart offers take a one-time answer";
    settle(id, answer);
    broadcast();
    return null;
  }
  if (spec.scope === "always" && item.request.capability_type === "network") {
    const host = normalizeHost(item.request.host);
    const domain = validDomainPattern(body.domain ?? host);
    if (!domain || !domainMatches(domain, host)) return "the pattern must match the requested host";
    if (isPrivateHost(host) && domain.includes("*")) return "private addresses need an exact rule";
    addNetworkRule({ client: item.client || "*", action: spec.allow ? "allow" : "deny", domain });
    saveRules();
  } else if (spec.scope === "always") {
    exactRules.set(item.key, { allow: spec.allow, summary: item.summary, client: item.client, createdAt: Date.now() });
    saveRules();
  }
  if (spec.scope === "once") onceAnswers.set(item.key, { answer, at: Date.now() });
  if (spec.scope === "session") sessionRules.set(`${item.request.session_id ?? ""}|${item.key}`, spec.allow);
  settle(id, answer);
  settleCovered();
  broadcast();
  return null;
};

const notify = (summary) => {
  if (!NOTIFY || process.platform !== "darwin") return;
  const script = `display notification ${JSON.stringify(summary)} with title "nono approval needed"`;
  execFile("osascript", ["-e", script], () => {});
};

/**
 * Handle one approval request from nono. `hookClient` is the authenticated
 * webhook client (null on the local Unix socket). Only proxy clients and the
 * local socket may name the workload a request came from (`request.client`).
 */
const handleApproval = (payload, hookClient, res) => {
  const request = payload?.request && typeof payload.request === "object" ? payload.request : {};
  const claimed = typeof request.client === "string" && CLIENT_NAME.test(request.client) ? request.client : "";
  const mayClaim = hookClient === null || PROXY_CLIENTS.has(hookClient);
  const client = mayClaim ? claimed || (hookClient ?? "") : hookClient;
  const id = String(request.request_id ?? crypto.randomUUID());
  const key = keyOf(request, client);
  const summary = describe(request);

  const standing = standingAnswer(request, client, key);
  if (standing !== undefined) {
    replyJson(res, { decision: ANSWERS[standing.answer].nono });
    remember({ id, client, summary, request }, standing.note ?? standing.answer, true);
    console.log(`auto ${standing.note ?? standing.answer}: ${label(client)}${summary}`);
    broadcast();
    return;
  }

  if (pending.size >= MAX_PENDING) {
    replyJson(res, { decision: "denied", reason: "too many pending approvals" });
    remember({ id, client, summary, request }, "denied", true);
    console.log(`overflow denied: ${label(client)}${summary}`);
    broadcast();
    return;
  }

  // No timer: a request waits until someone answers it, or until nono gives
  // up and closes the connection (its backend `timeout_secs`).
  const previous = onceAnswers.get(key);
  const item = {
    id,
    key,
    client,
    via: hookClient && hookClient !== client ? hookClient : null,
    backend: String(payload?.backend ?? ""),
    request,
    summary,
    // Set when the same target was answered "once" moments ago.
    repeatOf:
      previous !== undefined && Date.now() - previous.at < ONCE_REPEAT_WINDOW_MS ? previous.answer : undefined,
    receivedAt: Date.now(),
    res,
  };
  pending.set(id, item);
  // nono gave up or the session ended before anyone answered.
  res.on("close", () => {
    if (pending.get(id) === item) {
      pending.delete(id);
      remember(item, "abandoned");
      broadcast();
    }
  });
  console.log(`pending: ${label(client)}${summary}`);
  notify(`${label(client)}${summary}`);
  broadcast();
};

const recordActivity = (client, body) => {
  const method = String(body?.method ?? "GET").toUpperCase().slice(0, 16);
  const requestPath = String(body?.path ?? "/").slice(0, 300);
  const id = `${client}|${method} ${requestPath}`;
  const previous = activity.get(id);
  activity.delete(id);
  activity.set(id, {
    id,
    client,
    method,
    path: requestPath,
    status: Number(body?.status) || 0,
    duration: Number(body?.duration) || 0,
    websocket: Boolean(body?.websocket),
    count: (previous?.count ?? 0) + 1,
    lastSeen: Date.now(),
  });
  if (activity.size > MAX_ACTIVITY) activity.delete(activity.keys().next().value);
  broadcast();
};

// --- HTTP plumbing ---------------------------------------------------------------

const readBody = (req) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error("body too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });

const readJson = async (req) => {
  try {
    return JSON.parse(await readBody(req));
  } catch {
    return undefined;
  }
};

const sendJson = (res, status, payload) => {
  const body = JSON.stringify(payload);
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(body);
};

const secretMatches = (name, secret) => {
  const expected = CLIENTS.get(name);
  if (!expected) return false;
  return crypto.timingSafeEqual(expected, crypto.createHash("sha256").update(String(secret)).digest());
};

// nono -> approver.
// - Desktop socket: any POST is an approval; requests may name their client.
// - Per-client sockets (`socketClient`): the socket is the identity. POST /
//   is an approval, POST /activity reports incoming requests (proxies only).
// - TCP: each client calls /hook/<client>/<secret>, and proxies report
//   incoming requests to /activity/<client>/<secret>.
const webhookHandler = (transport, socketClient = null) => async (req, res) => {
  const url = new URL(req.url ?? "/", "http://webhook");
  if (transport === "tcp" && req.method === "GET" && url.pathname === "/healthz") {
    sendJson(res, 200, { ok: true });
    return;
  }
  if (req.method !== "POST") {
    res.writeHead(405).end();
    return;
  }
  let hookClient = socketClient;
  let kind = socketClient !== null && url.pathname === "/activity" ? "activity" : "hook";
  if (kind === "activity" && !PROXY_CLIENTS.has(socketClient)) {
    res.writeHead(404).end();
    return;
  }
  if (transport === "tcp") {
    const match = /^\/(hook|activity)\/([A-Za-z0-9._-]{1,64})\/([^/]+)$/.exec(url.pathname);
    if (!match || !secretMatches(match[2], decodeURIComponent(match[3]))) {
      res.writeHead(404).end();
      return;
    }
    [, kind, hookClient] = match;
  }
  const payload = await readJson(req);
  if (payload === undefined) {
    res.writeHead(400).end();
    return;
  }
  if (kind === "activity") {
    const claimed = typeof payload.client === "string" && CLIENT_NAME.test(payload.client) ? payload.client : "";
    recordActivity(PROXY_CLIENTS.has(hookClient) && claimed ? claimed : hookClient, payload);
    res.writeHead(204).end();
    return;
  }
  handleApproval(payload, hookClient, res);
};

// browser -> approver
const allowedHosts = new Set(
  [UI.hostHeader, `localhost:${UI.port}`, `127.0.0.1:${UI.port}`, PUBLIC_URL?.host].filter(Boolean),
);
const allowedOrigins = new Set(
  [`http://${UI.hostHeader}`, `http://localhost:${UI.port}`, `http://127.0.0.1:${UI.port}`, PUBLIC_URL?.origin].filter(
    Boolean,
  ),
);

/** Direct requests must address this server; routed ones must come from PUBLIC_URL's router. */
const hostAllowed = (req) => {
  const forwarded = req.headers["x-forwarded-host"];
  if (forwarded === undefined) return allowedHosts.has(req.headers.host);
  return (
    PUBLIC_URL !== null &&
    forwarded === PUBLIC_URL.host &&
    req.headers["x-forwarded-proto"] === PUBLIC_URL.protocol.slice(0, -1) &&
    (allowedHosts.has(req.headers.host) || req.headers.host === `${req.socket.localAddress}:${req.socket.localPort}`)
  );
};

const authorized = (req, url) =>
  hostAllowed(req) && (TOKEN === null || url.searchParams.get("token") === TOKEN || req.headers["x-token"] === TOKEN);

/** Changes must be same-origin JSON, so other sites cannot submit them. */
const mutationAllowed = (req) => {
  const site = req.headers["sec-fetch-site"];
  if (site !== undefined && site !== "same-origin") return false;
  const origin = req.headers.origin;
  if (origin !== undefined && !allowedOrigins.has(origin)) return false;
  return (req.headers["content-type"] ?? "").toLowerCase().startsWith("application/json");
};

const pageHtml = fs.readFileSync(new URL("./index.html", import.meta.url));

const uiServer = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://ui");
  if (req.method === "GET" && url.pathname === "/healthz") {
    sendJson(res, 200, { ok: true });
    return;
  }
  if (!authorized(req, url)) {
    res.writeHead(403, { "Content-Type": "text/plain" }).end("Open the URL printed by nono-approver.\n");
    return;
  }
  if (req.method === "GET") {
    if (url.pathname === "/") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
      });
      res.end(pageHtml);
      return;
    }
    if (url.pathname === "/state") return sendJson(res, 200, snapshot());
    if (url.pathname === "/rules/export") {
      const client = url.searchParams.get("client") ?? "";
      if (client && client !== "*" && !CLIENT_NAME.test(client)) return sendJson(res, 400, { error: "invalid client" });
      return sendJson(res, 200, exportProfile(client === "*" ? "" : client));
    }
    if (url.pathname === "/events") {
      if (clients.size >= MAX_UI_CLIENTS) {
        const oldest = clients.values().next().value;
        clients.delete(oldest);
        oldest.end();
      }
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
      });
      res.write(`retry: 3000\ndata: ${JSON.stringify(snapshot())}\n\n`);
      clients.add(res);
      req.on("close", () => clients.delete(res));
      return;
    }
    res.writeHead(404).end();
    return;
  }
  if (req.method !== "POST" || !mutationAllowed(req)) {
    res.writeHead(req.method === "POST" ? 403 : 405).end();
    return;
  }
  const body = await readJson(req);
  if (body === undefined || typeof body !== "object") return sendJson(res, 400, { error: "invalid JSON" });
  switch (url.pathname) {
    case "/decide": {
      if (!(body.decision in ANSWERS)) return sendJson(res, 400, { error: "unknown decision" });
      const error = decide(String(body.id), body.decision, body);
      return error ? sendJson(res, 409, { error }) : res.writeHead(204).end();
    }
    case "/review":
      return review(String(body.id), body) ? res.writeHead(204).end() : sendJson(res, 404, { error: "unknown review" });
    case "/rules/delete": {
      const removed = exactRules.delete(String(body.key));
      if (removed) {
        saveRules();
        broadcast();
      }
      return res.writeHead(removed ? 204 : 404).end();
    }
    case "/rules/network/add":
    case "/rules/network/update": {
      const domain = validDomainPattern(body.domain);
      const client = body.client === "*" || CLIENT_NAME.test(body.client ?? "") ? body.client : null;
      if (!domain || !client) return sendJson(res, 400, { error: "invalid domain pattern or client" });
      if (url.pathname.endsWith("/update")) {
        const index = networkRules.findIndex((rule) => rule.id === Number(body.id));
        if (index === -1) return sendJson(res, 404, { error: "unknown rule" });
        networkRules[index] = {
          ...networkRules[index],
          client,
          domain,
          action: body.action === "deny" ? "deny" : "allow",
          updatedAt: Date.now(),
        };
      } else {
        addNetworkRule({ client, action: body.action, domain });
      }
      saveRules();
      settleCovered();
      broadcast();
      return res.writeHead(204).end();
    }
    case "/rules/network/delete": {
      const before = networkRules.length;
      networkRules = networkRules.filter((rule) => rule.id !== Number(body.id));
      if (networkRules.length === before) return sendJson(res, 404, { error: "unknown rule" });
      saveRules();
      broadcast();
      return res.writeHead(204).end();
    }
    case "/rules/import": {
      const client = body.client === "*" || CLIENT_NAME.test(body.client ?? "") ? body.client : null;
      if (!client || typeof body.profile !== "object") return sendJson(res, 400, { error: "need client and profile" });
      const result = importProfile(client, body.profile);
      saveRules();
      settleCovered();
      broadcast();
      return sendJson(res, 200, result);
    }
    default:
      return res.writeHead(404).end();
  }
});

// --- startup -------------------------------------------------------------------

fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
fs.chmodSync(STATE_DIR, 0o700);
loadRules();

const listeners = [];
const listen = (server, target, describeTarget) =>
  new Promise((resolve) => {
    server.on("error", (error) => fail(`cannot listen on ${describeTarget}: ${error.message}`));
    listeners.push(server);
    if (typeof target === "string") server.listen(target, resolve);
    else server.listen(target.port, target.host, resolve);
  });

const socketPaths = [];
const listenSocket = async (socketPath, client) => {
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  fs.rmSync(socketPath, { force: true });
  await listen(http.createServer(webhookHandler("unix", client)), socketPath, socketPath);
  fs.chmodSync(socketPath, 0o600);
  socketPaths.push(socketPath);
  console.log(`webhook socket: unix://${socketPath}${client ? ` (client ${client})` : ""}`);
};
if (SOCKET_PATH) await listenSocket(SOCKET_PATH, null);
for (const [client, socketPath] of CLIENT_SOCKETS) await listenSocket(socketPath, client);
if (WEBHOOK) {
  await listen(http.createServer(webhookHandler("tcp")), WEBHOOK, WEBHOOK.hostHeader);
  console.log(`webhook:        http://${WEBHOOK.hostHeader}/hook/<client>/<secret> (clients: ${[...CLIENTS.keys()].join(", ")})`);
}
await listen(uiServer, UI, UI.hostHeader);
const pageUrl = PUBLIC_URL ? PUBLIC_URL.origin : `http://${UI.hostHeader}`;
console.log(`approval page:  ${pageUrl}/${TOKEN ? `?token=${TOKEN}` : ""}`);
console.log(
  `defaults:       ${DEFAULT_POLICY} (network ${DEFAULT_NETWORK}); always rules reply ${ALWAYS_REPLY}; rules in ${RULES_PATH}`,
);

setInterval(() => {
  for (const client of clients) client.write(": ping\n\n");
}, HEARTBEAT_MS).unref();

let stopping = false;
const shutdown = () => {
  if (stopping) return;
  stopping = true;
  for (const id of [...pending.keys()]) settle(id, "denied");
  for (const client of clients) client.end();
  for (const server of listeners) server.close();
  for (const socketPath of socketPaths) fs.rmSync(socketPath, { force: true });
  setTimeout(() => process.exit(0), 200).unref();
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
