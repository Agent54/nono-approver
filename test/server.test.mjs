// Starts the approver as nono would see it and exercises both deployments:
// desktop (Unix socket, token page) and shared service (TCP webhook, clients).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

const SERVER = new URL("../server.mjs", import.meta.url).pathname;
const T3_SECRET = "t3-code-secret-0123456789";
const CODEX_SECRET = "codex-secret-0123456789ab";
const PROXY_SECRET = "proxy-secret-0123456789ab";

const freePort = () =>
  new Promise((resolve) => {
    const server = http.createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });

async function start(t, extraEnv) {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "nono-approver-test-"));
  const uiPort = await freePort();
  const child = spawn(process.execPath, [SERVER], {
    env: {
      ...process.env,
      NONO_APPROVER_STATE_DIR: stateDir,
      NONO_APPROVER_UI_LISTEN: `127.0.0.1:${uiPort}`,
      NONO_APPROVER_NOTIFY: "off",
      ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stdout.on("data", (chunk) => (output += chunk));
  child.stderr.on("data", (chunk) => (output += chunk));
  t.after(() => {
    child.kill("SIGTERM");
    fs.rmSync(stateDir, { recursive: true, force: true });
  });
  for (let attempt = 0; attempt < 100 && !output.includes("approval page:"); attempt++) {
    if (child.exitCode !== null) break;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.match(output, /approval page:/, output);
  const token = /token=([0-9a-f]+)/.exec(output)?.[1];
  return { stateDir, uiPort, token, output: () => output };
}

const request = (options, body) =>
  new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString();
        let body = null;
        try {
          body = text ? JSON.parse(text) : null;
        } catch {
          body = text;
        }
        resolve({ status: res.statusCode, body });
      });
    });
    req.on("error", reject);
    req.end(body === undefined ? undefined : JSON.stringify(body));
  });

const ui = (app, method, urlPath, body) =>
  request(
    {
      host: "127.0.0.1",
      port: app.uiPort,
      path: urlPath,
      method,
      headers: {
        host: `127.0.0.1:${app.uiPort}`,
        "content-type": "application/json",
        ...(app.token ? { "x-token": app.token } : {}),
      },
    },
    body,
  );

const network = (host, port = 443, extra = {}) => ({
  backend: "xe",
  request: { capability_type: "network", request_id: `req-${Math.random()}`, host, port, session_id: "s1", ...extra },
});

/** Send an approval and answer it through the page if it waits. */
async function ask(app, send, approval, answer) {
  const pending = send(approval);
  if (answer) {
    let state;
    for (let attempt = 0; attempt < 50; attempt++) {
      state = (await ui(app, "GET", "/state")).body;
      if (state.pending.some((item) => item.id === approval.request.request_id)) break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    const result = await ui(app, "POST", "/decide", { id: approval.request.request_id, ...answer });
    assert.equal(result.status, 204, JSON.stringify(result.body));
  }
  return (await pending).body;
}

test("desktop mode: Unix socket, token page, rules persist in nono syntax", async (t) => {
  const app = await start(t, {});
  const socketPath = path.join(app.stateDir, "approval.sock");
  const send = (body) => request({ socketPath, path: "/", method: "POST" }, body);
  assert.ok(app.token);
  assert.equal((await request({ host: "127.0.0.1", port: app.uiPort, path: "/state", headers: { host: `127.0.0.1:${app.uiPort}` } })).status, 403);

  const first = await ask(app, send, network("api.github.com"), { decision: "allow_always", domain: "*.github.com" });
  assert.deepEqual(first, { decision: "allow_session" });
  // The saved rule answers without asking; requests without a client still work.
  assert.deepEqual(await send(network("uploads.github.com")).then((r) => r.body), { decision: "allow_session" });

  const exported = (await ui(app, "GET", "/rules/export")).body;
  assert.deepEqual(exported, { network: { allow_domain: ["*.github.com"], deny_domain: [] } });
  const saved = JSON.parse(fs.readFileSync(path.join(app.stateDir, "rules.json"), "utf8"));
  assert.equal(saved.version, 2);
  assert.equal(saved.network[0].client, "*");
});

test("shared mode: per-client secrets, proxy-reported clients, default deny, private guard", async (t) => {
  const webhookPort = await freePort();
  const app = await start(t, {
    NONO_APPROVER_SOCKET: "off",
    NONO_APPROVER_WEBHOOK_LISTEN: `127.0.0.1:${webhookPort}`,
    NONO_APPROVER_CLIENTS: `t3-code:${T3_SECRET},codex:${CODEX_SECRET},xe-proxy:${PROXY_SECRET}`,
    NONO_APPROVER_PROXY_CLIENTS: "xe-proxy",
    NONO_APPROVER_UI_AUTH: "none",
    NONO_APPROVER_ALWAYS_REPLY: "once",
    NONO_APPROVER_DEFAULT_NETWORK: "ask",
    NONO_APPROVER_DEFAULT: "deny",
    NONO_APPROVER_REVIEW_PROFILE: "{client}-approved",
  });
  const hook = (client, secret) => (body) =>
    request({ host: "127.0.0.1", port: webhookPort, path: `/hook/${client}/${secret}`, method: "POST" }, body);
  const proxy = hook("xe-proxy", PROXY_SECRET);

  // Wrong secrets look like unknown paths.
  assert.equal((await hook("t3-code", CODEX_SECRET)(network("a.example"))).status, 404);

  // The proxy names the client; an always rule only covers that client.
  const t3 = await ask(app, proxy, network("api.openai.com", 443, { client: "t3-code" }), {
    decision: "allow_always",
    domain: "api.openai.com",
  });
  assert.deepEqual(t3, { decision: "granted" });
  assert.deepEqual((await proxy(network("api.openai.com", 443, { client: "t3-code" }))).body, { decision: "granted" });
  const codexPending = proxy(network("api.openai.com", 443, { client: "codex" }));
  await new Promise((resolve) => setTimeout(resolve, 100));
  const state = (await ui(app, "GET", "/state")).body;
  assert.equal(state.pending.length, 1, "codex is asked separately");
  assert.equal(state.pending[0].client, "codex");
  assert.equal(state.pending[0].via, "xe-proxy");
  await ui(app, "POST", "/decide", { id: state.pending[0].id, decision: "denied" });
  assert.deepEqual((await codexPending).body, { decision: "denied" });

  // A harness hook cannot claim another client.
  const t3Hook = hook("t3-code", T3_SECRET);
  const claimed = t3Hook({ request: { capability_type: "command", request_id: "c1", command: "git", args: ["push"], client: "codex" } });
  assert.deepEqual((await claimed).body, { decision: "denied" }, "non-network default is deny");
  assert.equal((await ui(app, "GET", "/state")).body.history[0].client, "t3-code");

  // Catch-all rules never cover private addresses.
  assert.equal((await ui(app, "POST", "/rules/network/add", { action: "allow", client: "*", domain: "*" })).status, 204);
  assert.deepEqual((await proxy(network("example.org", 443, { client: "t3-code" }))).body, { decision: "granted" });
  const privatePending = proxy(network("192.168.1.1", 80, { client: "t3-code" }));
  await new Promise((resolve) => setTimeout(resolve, 100));
  const waiting = (await ui(app, "GET", "/state")).body.pending;
  assert.equal(waiting.length, 1);
  assert.equal(waiting[0].summary, "Network 192.168.1.1:80");
  assert.equal((await ui(app, "POST", "/decide", { id: waiting[0].id, decision: "allow_always", domain: "*" })).status, 409);
  await ui(app, "POST", "/decide", { id: waiting[0].id, decision: "denied" });
  await privatePending;

  // Invalid nono patterns are rejected; imports skip endpoint-scoped entries.
  for (const domain of ["foo*bar.com", "*.a.*.com", "https://x.com/a", "a.com:443"]) {
    assert.equal((await ui(app, "POST", "/rules/network/add", { action: "allow", client: "*", domain })).status, 400, domain);
  }
  const imported = await ui(app, "POST", "/rules/import", {
    client: "codex",
    profile: { network: { allow_domain: ["registry.npmjs.org", { domain: "github.com", endpoints: [] }], deny_domain: ["evil.example"] } },
  });
  assert.deepEqual(imported.body, { added: ["registry.npmjs.org", "evil.example"], skipped: ['{"domain":"github.com","endpoints":[]}'] });
  assert.deepEqual((await ui(app, "GET", "/rules/export?client=codex")).body, {
    network: { allow_domain: ["*", "registry.npmjs.org"], deny_domain: ["evil.example"] },
  });

  // Reviews save only to the client's own profile.
  const reviewPending = t3Hook({
    request: { capability_type: "denied_paths_review", request_id: "r1", profile: "xe-agent", items: [{ id: "0", kind: "path", path: "/x", access: "read" }] },
  });
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal((await ui(app, "POST", "/review", { id: "r1", decisions: [{ id: "0", decision: "grant", grant: "read" }] })).status, 204);
  assert.equal((await reviewPending).body.profile_name, "t3-code-approved");

  // Proxies report incoming requests.
  const activity = await request(
    { host: "127.0.0.1", port: webhookPort, path: `/activity/xe-proxy/${PROXY_SECRET}`, method: "POST" },
    { client: "t3-code", method: "GET", path: "/", status: 200, duration: 3 },
  );
  assert.equal(activity.status, 204);
  assert.equal((await ui(app, "GET", "/state")).body.activity[0].client, "t3-code");

  // Without a token, changes must still be same-origin JSON.
  const crossSite = await request(
    {
      host: "127.0.0.1",
      port: app.uiPort,
      path: "/rules/network/add",
      method: "POST",
      headers: { host: `127.0.0.1:${app.uiPort}`, "content-type": "application/json", origin: "https://evil.example" },
    },
    { action: "allow", client: "*", domain: "x.example" },
  );
  assert.equal(crossSite.status, 403);
});

test("per-client sockets: the socket is the identity, only the proxy may name a client", async (t) => {
  const socketDir = fs.mkdtempSync(path.join(os.tmpdir(), "nono-approver-sockets-"));
  t.after(() => fs.rmSync(socketDir, { recursive: true, force: true }));
  const t3Socket = path.join(socketDir, "t3-code", "approval.sock");
  const proxySocket = path.join(socketDir, "xe-proxy", "approval.sock");
  const app = await start(t, {
    NONO_APPROVER_SOCKET: "off",
    NONO_APPROVER_SOCKETS: `t3-code=${t3Socket},xe-proxy=${proxySocket}`,
    NONO_APPROVER_PROXY_CLIENTS: "xe-proxy",
    NONO_APPROVER_DEFAULT: "deny",
    NONO_APPROVER_DEFAULT_NETWORK: "allow",
  });
  const via = (socketPath, urlPath = "/") => (body) => request({ socketPath, path: urlPath, method: "POST" }, body);
  assert.equal(fs.statSync(t3Socket).mode & 0o777, 0o600);

  // A harness socket cannot speak for another client.
  await via(t3Socket)({ request: { capability_type: "command", request_id: "c1", command: "git", args: [], client: "codex" } });
  // The proxy socket names the harness behind a network request.
  await via(proxySocket)(network("api.openai.com", 443, { client: "t3-code" }));
  const history = (await ui(app, "GET", "/state")).body.history;
  assert.deepEqual(
    history.map((entry) => [entry.client, entry.decision]),
    [
      ["t3-code", "default allow"],
      ["t3-code", "default deny"],
    ],
  );

  // Only the proxy socket takes incoming-request reports.
  assert.equal((await via(t3Socket, "/activity")({ method: "GET", path: "/" })).status, 404);
  assert.equal((await via(proxySocket, "/activity")({ client: "t3-code", method: "GET", path: "/", status: 200 })).status, 204);
  const state = (await ui(app, "GET", "/state")).body;
  assert.equal(state.activity[0].client, "t3-code");
  assert.deepEqual(state.config.clients, ["t3-code"]);
});

test("version 1 rules files keep working", async (t) => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "nono-approver-legacy-"));
  fs.writeFileSync(
    path.join(stateDir, "rules.json"),
    JSON.stringify({
      "network|api.example.com|443": { allow: true, summary: "Network api.example.com:443", createdAt: 1 },
      "command|session|git|[\"push\"]": { allow: false, summary: "Command git push", createdAt: 1 },
    }),
  );
  const app = await start(t, { NONO_APPROVER_STATE_DIR: stateDir });
  const send = (body) => request({ socketPath: path.join(stateDir, "approval.sock"), path: "/", method: "POST" }, body);
  assert.deepEqual((await send(network("api.example.com"))).body, { decision: "allow_session" });
  const command = { request: { capability_type: "command", request_id: "c", caller: "session", command: "git", args: ["push"] } };
  assert.deepEqual((await send(command)).body, { decision: "deny_session" });
  assert.equal((await ui(app, "GET", "/state")).body.networkRules[0].domain, "api.example.com");
  fs.rmSync(stateDir, { recursive: true, force: true });
});
