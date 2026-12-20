// Black-box test: bin/govern.mjs reaches ACP through a proxy and a company
// CA from ~/.acp/network.json, and the inlined network block stays the same
// as lib/acp-net.mjs.
// Run with: node --test test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { CERT, CERT_SKIP, startTlsGateway, startConnectProxy, refusedPort } from "./_net-stubs.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GOVERN = join(ROOT, "bin", "govern.mjs");
const LIB = join(ROOT, "lib", "acp-net.mjs");
const NEEDS_CERT = { skip: CERT_SKIP };
const TOKEN = "gsk_hook_secret_token_123";

function homeWith(network) {
  const home = mkdtempSync(join(tmpdir(), "acp-tunnel-home-"));
  mkdirSync(join(home, ".acp"), { recursive: true });
  // A machine that has reached ACP before: an outage gets today's posture.
  writeFileSync(join(home, ".acp", "first-contact"), JSON.stringify({ at: "2026-01-01T00:00:00.000Z", client: "test/0" }) + "\n");
  if (network) {
    const p = join(home, ".acp", "network.json");
    writeFileSync(p, JSON.stringify({ source: "test", writtenAt: new Date().toISOString(), ...network }));
    chmodSync(p, 0o600); // as the installer writes it; the umask must not decide
  }
  return home;
}

// Asynchronous on purpose: the stubs live in this process, so a blocking
// spawn would stop them from answering. The env is explicit and never
// spreads process.env, so no proxy or CA setting leaks in from the machine.
function runHook(event, { home, base }) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [GOVERN], {
      env: {
        HOME: home,
        ACP_BEARER_TOKEN: TOKEN,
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
    child.stdin.end(JSON.stringify(event));
  });
}

const preEvent = (mode) => ({
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo hi" },
  session_id: "tunnel-test",
  permission_mode: mode,
});

function assertAllowed(res) {
  if (res === null) return; // allow with nothing to say: the hook writes nothing
  assert.notEqual(res.hookSpecificOutput?.permissionDecision, "deny", JSON.stringify(res));
  assert.doesNotMatch(JSON.stringify(res), /unreachable/i);
}

test("a. PreToolUse goes through the proxy to the gateway and is allowed", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const home = homeWith({ proxy: proxy.url, caFile: CERT });

  const res = await runHook(preEvent("default"), { home, base: gw.base });
  assertAllowed(res);
  assert.ok(proxy.connects.some((c) => c.target === `localhost:${gw.port}`), JSON.stringify(proxy.connects));
  const call = gw.seen.find((s) => s.url === "/govern/tool-use");
  assert.ok(call, "gateway saw /govern/tool-use");
  assert.equal(call.method, "POST");
  assert.equal(call.headers.authorization, `Bearer ${TOKEN}`);
});

test("b. a policy deny through the tunnel denies with the reason", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 200, json: { decision: "deny", reason: "blast radius" } }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const home = homeWith({ proxy: proxy.url, caFile: CERT });

  const res = await runHook(preEvent("default"), { home, base: gw.base });
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
  assert.match(res.systemMessage, /blast radius/);
});

test("c. PostToolUse goes through the tunnel to /govern/tool-output", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 200, json: { action: "allow" } }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const home = homeWith({ proxy: proxy.url, caFile: CERT });

  await runHook({
    hook_event_name: "PostToolUse",
    tool_name: "Bash",
    tool_input: { command: "echo hi" },
    tool_response: "hi",
    session_id: "tunnel-test",
    permission_mode: "default",
  }, { home, base: gw.base });
  const call = gw.seen.find((s) => s.url === "/govern/tool-output");
  assert.ok(call, "gateway saw /govern/tool-output");
  assert.equal(call.method, "POST");
  assert.ok(proxy.connects.length >= 1);
});

test("d. a proxy refusal goes direct: an unattended tier is governed, not blocked", NEEDS_CERT, async (t) => {
  for (const status of [407, 403]) {
    const gw = await startTlsGateway();
    const proxy = await startConnectProxy();
    t.after(() => { gw.close(); proxy.close(); });
    proxy.status = status;
    const home = homeWith({ proxy: proxy.url, caFile: CERT });

    const res = await runHook(preEvent("bypassPermissions"), { home, base: gw.base });
    assertAllowed(res);
    assert.ok(proxy.connects.length >= 1, `HTTP ${status}: the proxy was asked first`);
    assert.ok(gw.seen.some((s) => s.url === "/govern/tool-use"), `HTTP ${status}: the gateway was reached directly`);
  }
});

test("d2. a proxy refusal with the gateway also unreachable direct: the outage posture applies per tier, never the key", NEEDS_CERT, async (t) => {
  const port = await refusedPort();
  const base = `https://localhost:${port}`;
  for (const status of [407, 403]) {
    const proxy = await startConnectProxy();
    t.after(() => proxy.close());
    proxy.status = status;
    const home = homeWith({ proxy: proxy.url, caFile: CERT });

    const unattended = await runHook(preEvent("bypassPermissions"), { home, base });
    assert.equal(unattended.hookSpecificOutput.permissionDecision, "deny");
    assert.match(unattended.systemMessage, /Gateway unreachable/);
    assert.match(unattended.systemMessage, /fail-closed/i);
    assert.ok(unattended.systemMessage.includes(`refused the connection (HTTP ${status})`), unattended.systemMessage);
    assert.match(unattended.systemMessage, /direct connection also failed/);
    assert.doesNotMatch(unattended.systemMessage, /key rejected/i);
    assert.ok(!JSON.stringify(unattended).includes(TOKEN));

    const interactive = await runHook(preEvent("default"), { home, base });
    assert.notEqual(interactive.hookSpecificOutput?.permissionDecision, "deny", JSON.stringify(interactive));
    assert.match(interactive.systemMessage, /UNGOVERNED: gateway unreachable/);
    assert.doesNotMatch(interactive.systemMessage, /key rejected/i);
    assert.ok(proxy.connects.length >= 2);
  }
});

test("d3. proxy refused, and ACP rejects the key on the direct attempt: the key-rejected outcome", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 401, json: { ok: false, reason: "unauthenticated" } }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  proxy.status = 407;
  const home = homeWith({ proxy: proxy.url, caFile: CERT });

  const res = await runHook(preEvent("bypassPermissions"), { home, base: gw.base });
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
  assert.match(res.systemMessage, /Key rejected \(HTTP 401\)/);
  assert.equal(gw.seen.filter((s) => s.url === "/govern/tool-use").length, 1, "the check arrived directly, once");
});

for (const status of [401, 403]) {
  test(`d4. proxy refused, and a ${status} block page on the direct attempt: the unreachable outcome, not a rejected key`, NEEDS_CERT, async (t) => {
    const gw = await startTlsGateway(() => ({ status, raw: "<html>Blocked by your network administrator</html>", type: "text/html" }));
    const proxy = await startConnectProxy();
    t.after(() => { gw.close(); proxy.close(); });
    proxy.status = 407;
    const home = homeWith({ proxy: proxy.url, caFile: CERT });

    const res = await runHook(preEvent("bypassPermissions"), { home, base: gw.base });
    assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
    assert.match(res.systemMessage, /Gateway unreachable/);
    assert.match(res.systemMessage, new RegExp(`direct connection got HTTP ${status} that is not from ACP`));
    assert.doesNotMatch(res.systemMessage, /key rejected/i);
    assert.ok(!JSON.stringify(res).includes(TOKEN), "the key is never in the hook's output");
  });
}

test("d5. through a working proxy (the normal path), a 401 without ACP's body is still the key-rejected outcome, as before", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 401, raw: "", type: "text/plain" }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const home = homeWith({ proxy: proxy.url, caFile: CERT });

  const res = await runHook(preEvent("bypassPermissions"), { home, base: gw.base });
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
  assert.match(res.systemMessage, /Key rejected \(HTTP 401\)/);
  assert.ok(proxy.connects.length >= 1, "the check went through the proxy");
});

test("e. caFile only: direct TLS, allowed, the proxy sees nothing", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const home = homeWith({ proxy: null, caFile: CERT });

  const res = await runHook(preEvent("default"), { home, base: gw.base });
  assertAllowed(res);
  assert.equal(proxy.connects.length, 0);
  assert.ok(gw.seen.some((s) => s.url === "/govern/tool-use"));
});

test("f. no network.json: the untrusted certificate is refused and the outage posture applies", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  t.after(() => gw.close());
  const home = homeWith(null);

  const res = await runHook(preEvent("bypassPermissions"), { home, base: gw.base });
  assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
  assert.match(res.systemMessage, /Gateway unreachable/);
  assert.match(res.systemMessage, /fail-closed/i);
  assert.equal(gw.seen.length, 0);
});

/* File-read checks */

const GOVERN_SRC = readFileSync(GOVERN, "utf8");
const BEGIN = "// acp-net:begin";
const END = "// acp-net:end";

function blockParts() {
  const b = GOVERN_SRC.indexOf(BEGIN);
  const e = GOVERN_SRC.indexOf(END);
  assert.ok(b >= 0 && e > b, "bin/govern.mjs has one acp-net block");
  assert.equal(GOVERN_SRC.indexOf(BEGIN, b + 1), -1);
  return {
    inside: GOVERN_SRC.slice(b + BEGIN.length, e),
    outside: GOVERN_SRC.slice(0, b) + GOVERN_SRC.slice(e + END.length),
  };
}

test("no fetch( in bin/govern.mjs outside the acp-net block", () => {
  const code = blockParts().outside
    .split("\n")
    .filter((line) => !line.trim().startsWith("//"))
    .join("\n");
  assert.doesNotMatch(code, /(^|[^\w$.])fetch\(/);
  assert.equal((code.match(/acpFetch\(/g) ?? []).length, 3);
});

test("bin/govern.mjs has no static import of http, https, tls or net", () => {
  const re = /^\s*import\b[^;]*?["'](node:)?(http|https|tls|net)["']/m;
  assert.doesNotMatch(GOVERN_SRC, re);
  assert.doesNotMatch(readFileSync(LIB, "utf8"), re);
});

test("the acp-net block equals lib/acp-net.mjs without its header, imports and export", () => {
  const libLines = readFileSync(LIB, "utf8").split("\n");
  let lastImport = -1;
  libLines.forEach((line, i) => { if (/^import\s/.test(line)) lastImport = i; });
  assert.ok(lastImport >= 0);
  const expected = libLines.slice(lastImport + 1).join("\n").replace(/^export /gm, "").trim();
  assert.equal(blockParts().inside.trim(), expected);
});
