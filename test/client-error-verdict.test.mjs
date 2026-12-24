// A 4xx whose JSON body carries a deny or ask is ACP's verdict: it is applied
// and marks first contact. A 4xx without one (a block page, a rejected key)
// keeps the outage or key-rejected posture and never marks first contact.
// Run with: node --test test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { CERT, CERT_SKIP, startTlsGateway, startConnectProxy } from "./_net-stubs.mjs";

const GOVERN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "govern.mjs");
const NEEDS_CERT = { skip: CERT_SKIP };
const MODES = ["default", "auto", "bypassPermissions"];
const BLOCK_PAGE = "<html><body>Blocked by your network administrator</body></html>";
const ASK_TEXT = "[ACP] This call needs a person's approval and Codex cannot ask from a hook, so it is blocked. "
  + "Approve it in the ACP console, then run it again.\n\n";

const acp = (home, ...p) => join(home, ".acp", ...p);
const marked = (home) => existsSync(acp(home, "first-contact"));

// A machine that has never reached ACP, optionally with a network.json.
function newHome(network) {
  const home = mkdtempSync(join(tmpdir(), "acp-4xx-"));
  mkdirSync(acp(home), { recursive: true });
  if (network) {
    writeFileSync(acp(home, "network.json"), JSON.stringify(network));
    chmodSync(acp(home, "network.json"), 0o600); // the umask must not decide
  }
  return home;
}

// `reply` is { status, json } or { status, raw } for an HTML body.
async function withGateway(reply, fn) {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.statusCode = reply.status;
      res.setHeader("content-type", reply.raw === undefined ? "application/json" : "text/html");
      res.end(reply.raw ?? JSON.stringify(reply.json));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try { return await fn(`http://127.0.0.1:${server.address().port}`); } finally { server.close(); }
}

// Async spawn so the in-process stubs can answer; the env is built from
// scratch, so no ACP or proxy setting leaks in from the machine.
function runHook(home, base, mode) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [GOVERN], {
      env: {
        HOME: home,
        ACP_BEARER_TOKEN: "test-token",
        ACP_GOVERN_BASE: base,
        ACP_API_BASE: base,
        ACP_HARNESS: "codex",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (c) => { out += c; });
    child.stderr.on("data", () => {});
    child.once("error", reject);
    child.once("close", () => resolve(out.trim() ? JSON.parse(out) : null));
    child.stdin.end(JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "echo hi" }, session_id: "s", permission_mode: mode }));
  });
}

function assertDenied(res, text) {
  assert.equal(res?.hookSpecificOutput?.permissionDecision, "deny", JSON.stringify(res));
  assert.equal(res.systemMessage, text);
  assert.equal(res.hookSpecificOutput.permissionDecisionReason, text);
}

test("never connected, a 4xx carrying a deny: denied with ACP's reason on every tier, first-contact written", async () => {
  for (const status of [400, 401, 403, 429]) {
    await withGateway({ status, json: { decision: "deny", reason: "rate limit reached" } }, async (base) => {
      for (const mode of MODES) {
        const home = newHome();
        assertDenied(await runHook(home, base, mode), "[ACP] Denied by policy: rate limit reached");
        assert.match(JSON.parse(readFileSync(acp(home, "first-contact"), "utf8")).client, /^codex-plugin\/\d+\.\d+\.\d+$/);
        assert.equal(existsSync(acp(home, "lapse.log")), false, "a verdict is not a lapse");
      }
    });
  }
});

test("a 4xx deny without a reason names the HTTP status", async () => {
  const home = newHome();
  const res = await withGateway({ status: 429, json: { decision: "deny" } }, (base) => runHook(home, base, "auto"));
  assertDenied(res, "[ACP] Denied by policy: denied (HTTP 429)");
  assert.ok(marked(home));
});

test("never connected, a 4xx carrying an ask: blocked with the approval text, first-contact written", async () => {
  const home = newHome();
  const res = await withGateway({ status: 403, json: { decision: "ask", reason: "needs review" } }, (base) => runHook(home, base, "auto"));
  assertDenied(res, ASK_TEXT + "needs review");
  assert.ok(marked(home));
});

test("once connected, an interactive 4xx carrying a deny is denied, not let through as an outage", async () => {
  const home = newHome();
  await withGateway({ status: 429, json: { decision: "deny", reason: "rate limit reached" } }, async (base) => {
    for (let i = 0; i < 2; i++) {
      assertDenied(await runHook(home, base, "default"), "[ACP] Denied by policy: rate limit reached");
    }
  });
});

test("never connected, a 4xx HTML block page: the outage or key-rejected posture as before, first-contact not written", async () => {
  for (const status of [404, 429]) {
    const home = newHome();
    const res = await withGateway({ status, raw: BLOCK_PAGE }, (base) => runHook(home, base, "auto"));
    assert.equal(res.hookSpecificOutput.permissionDecision, "allow");
    assert.match(res.systemMessage, /^\[ACP\] This machine isn't protected yet/);
    assert.match(readFileSync(acp(home, "lapse.log"), "utf8"), /"posture":"never-connected"/);
    assert.equal(marked(home), false);
  }
  for (const status of [401, 403]) {
    const home = newHome();
    const res = await withGateway({ status, raw: BLOCK_PAGE }, (base) => runHook(home, base, "auto"));
    assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
    assert.match(res.systemMessage, new RegExp(`Key rejected \\(HTTP ${status}\\)`));
    assert.equal(marked(home), false);
  }
});

test("a 4xx carrying an allow is not a verdict: first-contact not written", async () => {
  const home = newHome();
  const res = await withGateway({ status: 403, json: { decision: "allow" } }, (base) => runHook(home, base, "auto"));
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
  assert.match(res.systemMessage, /Key rejected \(HTTP 403\)/);
  assert.equal(marked(home), false);
});

for (const status of [401, 403]) {
  test(`never connected, proxy refused, a direct ${status} without ACP's body: not a rejected key, first-contact not written`, NEEDS_CERT, async (t) => {
    for (const reply of [{ raw: BLOCK_PAGE, type: "text/html" }, { json: { message: "Forbidden" } }]) {
      const gw = await startTlsGateway(() => ({ status, ...reply }));
      const proxy = await startConnectProxy();
      t.after(() => { gw.close(); proxy.close(); });
      proxy.status = 407;
      const home = newHome({ proxy: proxy.url, caFile: CERT });

      const res = await runHook(home, gw.base, "bypassPermissions");
      assert.equal(res.hookSpecificOutput.permissionDecision, "allow");
      assert.match(res.systemMessage, /^\[ACP\] This machine isn't protected yet/);
      assert.match(res.systemMessage, new RegExp(`direct connection got HTTP ${status} that is not from ACP`));
      assert.doesNotMatch(res.systemMessage, /key rejected/i);
      assert.equal(marked(home), false);
    }
  });
}

test("never connected, proxy refused, a direct 403 carrying a deny: the verdict is applied, first-contact written", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 403, json: { decision: "deny", reason: "blast radius" } }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  proxy.status = 407;
  const home = newHome({ proxy: proxy.url, caFile: CERT });

  assertDenied(await runHook(home, gw.base, "bypassPermissions"), "[ACP] Denied by policy: blast radius");
  assert.ok(marked(home));
});

for (const status of [401, 403]) {
  test(`never connected, proxy refused, a direct ${status} verdict without a reason: still applied, first-contact written`, NEEDS_CERT, async (t) => {
    for (const [decision, text] of [["deny", `[ACP] Denied by policy: denied (HTTP ${status})`], ["ask", ASK_TEXT + "approval required"]]) {
      const gw = await startTlsGateway(() => ({ status, json: { decision } }));
      const proxy = await startConnectProxy();
      t.after(() => { gw.close(); proxy.close(); });
      proxy.status = 407;
      const home = newHome({ proxy: proxy.url, caFile: CERT });

      assertDenied(await runHook(home, gw.base, "bypassPermissions"), text);
      assert.ok(marked(home));
    }
  });
}
