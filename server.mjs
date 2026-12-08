#!/usr/bin/env node
// Answers nono approval webhooks (protocol v1) from a local web page.
//
// nono talks to a Unix socket in a directory the sandbox cannot write, so a
// sandboxed process cannot replace the endpoint. The page runs on loopback and
// every API call needs a per-start token, so other local processes cannot
// answer requests on your behalf.
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { execFile } from "node:child_process";

const STATE_DIR =
  process.env.NONO_APPROVER_STATE_DIR ?? path.join(os.homedir(), ".local/state/nono-approver");
const SOCKET_PATH = path.join(STATE_DIR, "approval.sock");
const RULES_PATH = path.join(STATE_DIR, "rules.json");
const UI_HOST = "127.0.0.1";
const UI_PORT = Number(process.env.NONO_APPROVER_PORT ?? 7377);
const TOKEN = process.env.NONO_APPROVER_TOKEN ?? crypto.randomBytes(16).toString("hex");
const HISTORY_LIMIT = 50;

// What the page may send, and what nono receives for it. Session and always
// answers use nono's session decisions so nono also stops asking where it can.
const ANSWERS = {
  granted: { nono: "granted", allow: true, scope: "once" },
  denied: { nono: "denied", allow: false, scope: "once" },
  allow_session: { nono: "allow_session", allow: true, scope: "session" },
  deny_session: { nono: "deny_session", allow: false, scope: "session" },
  allow_always: { nono: "allow_session", allow: true, scope: "always" },
  deny_always: { nono: "deny_session", allow: false, scope: "always" },
};

/** @type {Map<string, {id: string, key: string, backend: string, request: any, summary: string, receivedAt: number, res: http.ServerResponse, timer: undefined}>} */
const pending = new Map();
const history = [];
const clients = new Set();
/** session id + key -> allow */
const sessionRules = new Map();
/** key -> { allow, summary, createdAt } */
const alwaysRules = new Map();

const loadRules = () => {
  try {
    for (const [key, rule] of Object.entries(JSON.parse(fs.readFileSync(RULES_PATH, "utf8")))) {
      alwaysRules.set(key, rule);
    }
  } catch {}
};

const saveRules = () => {
  const tmp = `${RULES_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(alwaysRules), null, 2), { mode: 0o600 });
  fs.renameSync(tmp, RULES_PATH);
};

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

// The scope one answer covers. Endpoint answers follow nono's own cache key,
// so a rule covers the matched rule label rather than one exact path.
const keyOf = (request) => {
  switch (request.capability_type) {
    case "network":
      return `network|${request.host}|${request.port}`;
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
      // Each review or restart offer is answered on its own; no standing
      // rule covers it.
      return `${request.capability_type}|${request.request_id}`;
    default:
      return `other|${JSON.stringify(request)}`;
  }
};

const snapshot = () => ({
  pending: [...pending.values()].map(({ res, timer, ...item }) => item),
  history,
  rules: [...alwaysRules.entries()].map(([key, rule]) => ({ key, ...rule })),
});

const broadcast = () => {
  const data = `data: ${JSON.stringify(snapshot())}\n\n`;
  for (const client of clients) client.write(data);
};

const remember = (item, decision, auto = false) => {
  history.unshift({
    id: item.id,
    summary: item.summary,
    reason: item.request.reason ?? null,
    decision,
    auto,
    decidedAt: Date.now(),
  });
  history.length = Math.min(history.length, HISTORY_LIMIT);
};

const reply = (res, decision) => replyJson(res, { decision });

const replyJson = (res, payload) => {
  const body = JSON.stringify(payload);
  res.writeHead(200, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
};

const settle = (id, answer, auto = false, extra = {}) => {
  const item = pending.get(id);
  if (item === undefined) return false;
  pending.delete(id);
  clearTimeout(item.timer);
  const nonoDecision = ANSWERS[answer]?.nono ?? answer;
  replyJson(item.res, { decision: nonoDecision, ...extra });
  remember(item, extra.path_approval ? `${answer} + ask per path` : answer, auto);
  console.log(`${auto ? "auto " : ""}${answer}: ${item.summary}`);
  return true;
};

/// "Allow, then ask per path": nono saves the host with a per-path approval
/// policy (from the next run). Only for HTTPS network requests.
const PATH_APPROVAL_SCOPES = new Set(["first_segment", "two_segments", "exact_path"]);
const pathApprovalAllowed = (request) =>
  request.capability_type === "network" && Number(request.port) === 443;

const standingAnswer = (sessionId, key) => {
  const sessionAllow = sessionRules.get(`${sessionId}|${key}`);
  if (sessionAllow !== undefined) return sessionAllow ? "allow_session" : "deny_session";
  const rule = alwaysRules.get(key);
  if (rule !== undefined) return rule.allow ? "allow_always" : "deny_always";
  return undefined;
};

const REVIEW_DECISIONS = new Set(["grant", "deny", "suppress"]);
const REVIEW_GRANTS = new Set(["allow", "read", "write"]);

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
  clearTimeout(item.timer);
  replyJson(item.res, { decisions, confirm_policy_overrides: body.confirm_policy_overrides === true });
  const count = (name) => decisions.filter((d) => d.decision === name).length;
  remember(item, `reviewed: ${count("grant")} granted, ${count("suppress")} suppressed, ${item.request.items.length - count("grant") - count("suppress")} denied`);
  console.log(`reviewed: ${item.summary}`);
  broadcast();
  return true;
};

const decide = (id, answer, pathApproval) => {
  const item = pending.get(id);
  const spec = ANSWERS[answer];
  if (pathApproval !== undefined) {
    // Allow this connection once; nono saves the per-path policy.
    if (item === undefined || answer !== "granted" || !PATH_APPROVAL_SCOPES.has(pathApproval)) return false;
    if (!pathApprovalAllowed(item.request)) return false;
    settle(id, answer, false, { path_approval: pathApproval });
    broadcast();
    return true;
  }
  // Reviews are answered per item through /review.
  if (item === undefined || spec === undefined || isReview(item.request)) return false;
  if (isRestartOffer(item.request)) {
    // Restart now or not now; never a standing rule.
    if (spec.scope !== "once") return false;
    settle(id, answer);
    broadcast();
    return true;
  }
  if (spec.scope === "once") onceAnswers.set(item.key, { answer, at: Date.now() });
  const sessionId = item.request.session_id ?? "";
  if (spec.scope === "session") sessionRules.set(`${sessionId}|${item.key}`, spec.allow);
  if (spec.scope === "always") {
    alwaysRules.set(item.key, { allow: spec.allow, summary: item.summary, createdAt: Date.now() });
    saveRules();
  }
  settle(id, answer);
  // Requests that queued up behind this one are covered by the new rule.
  for (const other of [...pending.values()]) {
    const standing = standingAnswer(other.request.session_id ?? "", other.key);
    if (standing !== undefined) settle(other.id, standing, true);
  }
  broadcast();
  return true;
};

const readBody = (req) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });

const notify = (summary) => {
  if (process.platform !== "darwin") return;
  const script = `display notification ${JSON.stringify(summary)} with title "nono approval needed"`;
  execFile("osascript", ["-e", script], () => {});
};

// nono -> approver
const webhookServer = http.createServer(async (req, res) => {
  if (req.method !== "POST") {
    res.writeHead(405).end();
    return;
  }
  let payload;
  try {
    payload = JSON.parse(await readBody(req));
  } catch {
    res.writeHead(400).end();
    return;
  }
  const request = payload.request ?? {};
  const id = String(request.request_id ?? crypto.randomUUID());
  const key = keyOf(request);
  const summary = describe(request);

  const standing = standingAnswer(request.session_id ?? "", key);
  if (standing !== undefined) {
    reply(res, ANSWERS[standing].nono);
    remember({ id, summary, request }, standing, true);
    console.log(`auto ${standing}: ${summary}`);
    broadcast();
    return;
  }

  // No timer: a request waits until someone answers it, or until nono gives
  // up and closes the connection (its backend `timeout_secs`).
  const previous = onceAnswers.get(key);
  const item = {
    id,
    key,
    backend: String(payload.backend ?? ""),
    request,
    summary,
    // Set when the same target was answered "once" moments ago.
    repeatOf:
      previous !== undefined && Date.now() - previous.at < ONCE_REPEAT_WINDOW_MS
        ? previous.answer
        : undefined,
    receivedAt: Date.now(),
    res,
    timer: undefined,
  };
  pending.set(id, item);
  // nono gave up or the session ended before anyone answered.
  res.on("close", () => {
    if (pending.get(id) === item) {
      pending.delete(id);
      clearTimeout(item.timer);
      remember(item, "abandoned");
      broadcast();
    }
  });
  console.log(`pending: ${summary}`);
  notify(summary);
  broadcast();
});

// browser -> approver
const authorized = (req, url) =>
  (req.headers.host === `${UI_HOST}:${UI_PORT}` || req.headers.host === `localhost:${UI_PORT}`) &&
  (url.searchParams.get("token") === TOKEN || req.headers["x-token"] === TOKEN);

const readJson = async (req) => {
  try {
    return JSON.parse(await readBody(req));
  } catch {
    return undefined;
  }
};

const uiServer = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://${UI_HOST}:${UI_PORT}`);
  if (!authorized(req, url)) {
    res.writeHead(403, { "Content-Type": "text/plain" }).end("Open the URL printed by nono-approver.\n");
    return;
  }
  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(fs.readFileSync(new URL("./index.html", import.meta.url)));
    return;
  }
  if (req.method === "GET" && url.pathname === "/state") {
    res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(snapshot()));
    return;
  }
  if (req.method === "GET" && url.pathname === "/events") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-store",
      Connection: "keep-alive",
    });
    res.write(`data: ${JSON.stringify(snapshot())}\n\n`);
    clients.add(res);
    req.on("close", () => clients.delete(res));
    return;
  }
  if (req.method === "POST" && url.pathname === "/decide") {
    const body = await readJson(req);
    if (body === undefined || !(body.decision in ANSWERS)) {
      res.writeHead(400).end();
      return;
    }
    const pathApproval = typeof body.path_approval === "string" ? body.path_approval : undefined;
    res.writeHead(decide(String(body.id), body.decision, pathApproval) ? 204 : 404).end();
    return;
  }
  if (req.method === "POST" && url.pathname === "/review") {
    const body = await readJson(req);
    if (body === undefined) {
      res.writeHead(400).end();
      return;
    }
    res.writeHead(review(String(body.id), body) ? 204 : 404).end();
    return;
  }
  if (req.method === "POST" && url.pathname === "/rules/delete") {
    const body = await readJson(req);
    const removed = body !== undefined && alwaysRules.delete(String(body.key));
    if (removed) {
      saveRules();
      broadcast();
    }
    res.writeHead(removed ? 204 : 404).end();
    return;
  }
  res.writeHead(404).end();
});

fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
fs.chmodSync(STATE_DIR, 0o700);
fs.rmSync(SOCKET_PATH, { force: true });
loadRules();

webhookServer.listen(SOCKET_PATH, () => {
  fs.chmodSync(SOCKET_PATH, 0o600);
  console.log(`webhook socket: unix://${SOCKET_PATH}`);
});

uiServer.listen(UI_PORT, UI_HOST, () => {
  console.log(`approval page:  http://${UI_HOST}:${UI_PORT}/?token=${TOKEN}`);
});

const shutdown = () => {
  for (const id of [...pending.keys()]) settle(id, "denied");
  fs.rmSync(SOCKET_PATH, { force: true });
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
