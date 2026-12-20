// Never-connected rule: a machine whose hook has never had an answer from ACP
// (no ~/.acp/first-contact) proceeds on every tier during an outage, with a
// rate-limited "not protected yet" notice and a lapse.log line. After the
// first verdict, today's fail posture applies unchanged.
// Run with: node --test test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");
const TIMEOUT_DETAIL = "request timed out twice";
const SEED = JSON.stringify({ at: "2026-01-01T00:00:00.000Z", client: "test/0" }) + "\n";

// The notice text, as shared by every ACP hook on the machine.
function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail));
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + "This call was not checked by ACP; it is listed in ~/.acp/lapse.log. "
    + "Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer."
    + (cert ? " The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate." : "");
}

const newHome = () => mkdtempSync(join(tmpdir(), "acp-never-"));
const acp = (home, ...p) => join(home, ".acp", ...p);
function seedFirstContact(home) {
  mkdirSync(acp(home), { recursive: true });
  writeFileSync(acp(home, "first-contact"), SEED);
}
function lapseLines(home) {
  if (!existsSync(acp(home, "lapse.log"))) return [];
  return readFileSync(acp(home, "lapse.log"), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

// A stub gateway. `reply` null = accepts the connection and never answers
// (a dead gateway); otherwise { status, json } or { status, raw } for an HTML body.
async function startGateway(reply) {
  const sockets = new Set();
  const server = createServer((req, res) => {
    req.resume();
    if (reply === null) return;
    req.on("end", () => {
      res.statusCode = reply.status;
      res.setHeader("content-type", reply.raw === undefined ? "application/json" : "text/html");
      res.end(reply.raw ?? JSON.stringify(reply.json));
    });
  });
  server.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    base: `http://127.0.0.1:${server.address().port}`,
    close: () => { for (const s of sockets) s.destroy(); server.close(); },
  };
}

// Async spawn so the in-process stub can answer. The env is built from
// scratch, so no ACP_FAIL_MODE or proxy setting leaks in from the machine.
function runHook(home, base, mode, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [GOVERN], {
      env: {
        PATH: process.env.PATH,
        HOME: home,
        ACP_BEARER_TOKEN: "test-token",
        ACP_GOVERN_BASE: base,
        ACP_API_BASE: base,
        ACP_HARNESS: "codex",
        ACP_FIRST_ATTEMPT_MS: "300",
        ACP_RETRY_ATTEMPT_MS: "300",
        ...extraEnv,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (c) => { out += c; });
    child.stderr.on("data", () => {});
    child.once("error", reject);
    child.once("close", () => resolve(out.trim() ? JSON.parse(out) : null));
    child.stdin.end(JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "echo hi" }, session_id: "nc", permission_mode: mode }));
  });
}

async function withGateway(reply, fn) {
  const gw = await startGateway(reply);
  try { return await fn(gw.base); } finally { gw.close(); }
}
const dead = (fn) => withGateway(null, fn);

function assertProceeds(res) {
  if (res === null) return;
  assert.notEqual(res.hookSpecificOutput?.permissionDecision, "deny", JSON.stringify(res));
}
function assertBlocked(res) {
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny", JSON.stringify(res));
  assert.match(res.systemMessage, /stays blocked/);
}

test("1-3. never connected, unattended, dead gateway: proceeds with a notice at most every 10 minutes, every call logged", async () => {
  const home = newHome();
  await dead(async (base) => {
    const first = await runHook(home, base, "bypassPermissions");
    assert.equal(first.hookSpecificOutput.permissionDecision, "allow");
    assert.match(first.systemMessage, /This machine isn't protected yet/);
    assert.equal(first.systemMessage, notProtectedMessage(TIMEOUT_DETAIL));
    let lines = lapseLines(home);
    assert.equal(lines.length, 1);
    assert.equal(lines[0].posture, "never-connected");
    assert.equal(lines[0].tier, "background");
    assert.equal(lines[0].detail, TIMEOUT_DETAIL);
    assert.ok(readFileSync(acp(home, "lapse.log"), "utf8").includes('"posture":"never-connected"'));
    assert.equal(existsSync(acp(home, "first-contact")), false);

    // 2. Same machine, second call: proceeds silently, still logged.
    const second = await runHook(home, base, "auto");
    assert.equal(second.hookSpecificOutput.permissionDecision, "allow");
    assert.equal("systemMessage" in second, false);
    assert.equal(lapseLines(home).length, 2);

    // 3. Ten minutes later the notice comes back.
    writeFileSync(acp(home, "notices", "not-protected"), new Date(Date.now() - 11 * 60 * 1000).toISOString());
    const third = await runHook(home, base, "bypassPermissions");
    assert.equal(third.hookSpecificOutput.permissionDecision, "allow");
    assert.equal(third.systemMessage, notProtectedMessage(TIMEOUT_DETAIL));
    lines = lapseLines(home);
    assert.equal(lines.length, 3);
    assert.ok(lines.every((l) => l.posture === "never-connected"));
    assert.equal(existsSync(acp(home, "first-contact")), false);
  });
});

test("4. first-contact present, unattended, dead gateway: blocked as today", async () => {
  const home = newHome();
  seedFirstContact(home);
  await dead(async (base) => {
    for (const mode of ["auto", "bypassPermissions"]) {
      const res = await runHook(home, base, mode);
      assertBlocked(res);
      assert.match(res.systemMessage, /Gateway unreachable/);
      assert.doesNotMatch(res.systemMessage, /isn't protected yet/);
    }
  });
  assert.equal(readFileSync(acp(home, "first-contact"), "utf8"), SEED);
  assert.equal(lapseLines(home).length, 0);
});

test("5. the first verdict writes first-contact once; after it an outage blocks unattended tiers", async () => {
  const home = newHome();
  const allow = { status: 200, json: { decision: "allow" } };
  await withGateway(allow, async (base) => assertProceeds(await runHook(home, base, "bypassPermissions")));
  const written = readFileSync(acp(home, "first-contact"), "utf8");
  assert.ok(written.endsWith("\n"));
  assert.equal(written.trim().split("\n").length, 1);
  const rec = JSON.parse(written);
  assert.deepEqual(Object.keys(rec).sort(), ["at", "client"]);
  assert.ok(!Number.isNaN(Date.parse(rec.at)));
  assert.match(rec.client, /^codex-plugin\/\d+\.\d+\.\d+$/);

  await dead(async (base) => assertBlocked(await runHook(home, base, "bypassPermissions")));

  await withGateway(allow, async (base) => assertProceeds(await runHook(home, base, "auto")));
  assert.equal(readFileSync(acp(home, "first-contact"), "utf8"), written);
});

test("5b. a policy deny is a verdict too and marks first contact", async () => {
  const home = newHome();
  const res = await withGateway({ status: 200, json: { decision: "deny", reason: "no" } }, (base) => runHook(home, base, "auto"));
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
  assert.ok(existsSync(acp(home, "first-contact")));
});

test("6. never connected, 401: blocked with the key-rejected text, first-contact not written", async () => {
  for (const status of [401, 403]) {
    const home = newHome();
    const res = await withGateway({ status, json: { error: "invalid key" } }, (base) => runHook(home, base, "auto"));
    assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
    assert.match(res.systemMessage, new RegExp(`Key rejected \\(HTTP ${status}\\)`));
    assert.doesNotMatch(res.systemMessage, /isn't protected yet/);
    assert.equal(existsSync(acp(home, "first-contact")), false);
  }
});

test("7. never connected, 503, unattended: proceeds with the notice", async () => {
  const home = newHome();
  const res = await withGateway({ status: 503, json: { error: "down" } }, (base) => runHook(home, base, "auto"));
  assert.equal(res.hookSpecificOutput.permissionDecision, "allow");
  assert.equal(res.systemMessage, notProtectedMessage("HTTP 503 Service Unavailable"));
  assert.equal(existsSync(acp(home, "first-contact")), false);
  assert.equal(lapseLines(home)[0].posture, "never-connected");
});

test("7b. never connected, 404 / 407 / 429, unattended: proceeds with the notice, first-contact not written", async () => {
  for (const status of [404, 407, 429]) {
    const home = newHome();
    const res = await withGateway({ status, json: { error: "x" } }, (base) => runHook(home, base, "auto"));
    assert.equal(res.hookSpecificOutput.permissionDecision, "allow", String(status));
    assert.match(res.systemMessage, /^\[ACP\] This machine isn't protected yet/);
    assert.equal(existsSync(acp(home, "first-contact")), false);
    assert.equal(lapseLines(home)[0].posture, "never-connected");
  }
});

test("7c. never connected, a 200 HTML page (captive portal), unattended: proceeds with the notice, first-contact not written", async () => {
  const home = newHome();
  const res = await withGateway({ status: 200, raw: "<html><body>Sign in to the network</body></html>" }, (base) => runHook(home, base, "auto"));
  assert.equal(res.hookSpecificOutput.permissionDecision, "allow");
  assert.match(res.systemMessage, /^\[ACP\] This machine isn't protected yet/);
  assert.equal(existsSync(acp(home, "first-contact")), false);
  assert.equal(lapseLines(home)[0].posture, "never-connected");
});

test("8. never connected, operator chose fail closed: unattended tiers blocked as today", async () => {
  await dead(async (base) => {
    const fileHome = newHome();
    mkdirSync(acp(fileHome), { recursive: true });
    writeFileSync(acp(fileHome, "failmode"), "closed\n");
    assertBlocked(await runHook(fileHome, base, "bypassPermissions"));

    const envHome = newHome();
    assertBlocked(await runHook(envHome, base, "auto", { ACP_FAIL_MODE: "closed" }));

    // An ACP_FAIL_MODE value other than open or closed is ignored: the file decides.
    assertBlocked(await runHook(fileHome, base, "auto", { ACP_FAIL_MODE: "sideways" }));

    // ACP_FAIL_MODE=open is read before the file, so the never-connected rule applies.
    const open = await runHook(fileHome, base, "auto", { ACP_FAIL_MODE: "open" });
    assert.equal(open.hookSpecificOutput.permissionDecision, "allow");
    assert.equal(open.systemMessage, notProtectedMessage(TIMEOUT_DETAIL));
    assert.equal(lapseLines(fileHome).at(-1).posture, "never-connected");
  });
});

test("never connected, connection refused: the notice names the system error code", async () => {
  // A port that was just free: nothing listens there now.
  const probe = createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${probe.address().port}`;
  await new Promise((r) => probe.close(r));
  const home = newHome();
  const res = await runHook(home, base, "auto");
  assert.equal(res.hookSpecificOutput.permissionDecision, "allow");
  assert.equal(res.systemMessage, notProtectedMessage("fetch failed: ECONNREFUSED"));
  assert.equal(lapseLines(home)[0].detail, "fetch failed: ECONNREFUSED");
});

test("9. interactive, first-contact present, failmode closed: proceeds with the UNGOVERNED text as today", async () => {
  const home = newHome();
  seedFirstContact(home);
  writeFileSync(acp(home, "failmode"), "closed\n");
  const res = await dead((base) => runHook(home, base, "default"));
  assert.equal(res.hookSpecificOutput.permissionDecision, "allow");
  assert.match(res.systemMessage, /UNGOVERNED: gateway unreachable/);
});

test("10. first-contact as a directory counts as connected", async () => {
  const home = newHome();
  mkdirSync(acp(home, "first-contact"), { recursive: true });
  const res = await dead((base) => runHook(home, base, "bypassPermissions"));
  assertBlocked(res);
});

test("never connected, interactive, dead gateway: the not-protected notice replaces UNGOVERNED and is rate-limited", async () => {
  const home = newHome();
  await dead(async (base) => {
    const first = await runHook(home, base, "default");
    assert.equal(first.hookSpecificOutput.permissionDecision, "allow");
    assert.equal(first.systemMessage, notProtectedMessage(TIMEOUT_DETAIL));
    const second = await runHook(home, base, "default");
    assert.equal(second.hookSpecificOutput.permissionDecision, "allow");
    assert.equal("systemMessage" in second, false);
  });
  const lines = lapseLines(home);
  assert.equal(lines.length, 2);
  assert.ok(lines.every((l) => l.posture === "never-connected" && l.tier === "interactive"));
});

test("never connected but the call cannot be logged: unattended tiers blocked as today", async () => {
  const home = newHome();
  mkdirSync(acp(home, "lapse.log"), { recursive: true });
  const res = await dead((base) => runHook(home, base, "bypassPermissions"));
  assertBlocked(res);
  assert.doesNotMatch(res.systemMessage, /isn't protected yet/);
});

test("never connected but ~/.acp is not writable (first contact could never be recorded): unattended tiers blocked as today", async (t) => {
  if (process.getuid?.() === 0) { t.diagnostic("root ignores directory permissions; covered by the lapse.log case"); return; }
  const home = newHome();
  mkdirSync(acp(home), { recursive: true });
  writeFileSync(acp(home, "lapse.log"), "");
  chmodSync(acp(home, "lapse.log"), 0o666);
  chmodSync(acp(home), 0o555);
  try {
    const res = await dead((base) => runHook(home, base, "auto"));
    assertBlocked(res);
    assert.doesNotMatch(res.systemMessage, /isn't protected yet/);
  } finally {
    chmodSync(acp(home), 0o755);
  }
});
