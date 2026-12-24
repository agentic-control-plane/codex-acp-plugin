#!/usr/bin/env node

// ACP Governance Hook — Pre- and Post-ToolUse interceptor
//
// Dispatches on input.hook_event_name:
//   PreToolUse  (default)  — /govern/tool-use   — can deny the call
//   PostToolUse            — /govern/tool-output — scans returned data
//
// PreToolUse flow (v0.5.0):
//   1. Call /govern/tool-use to get the policy decision (deny / ask / allow).
//   2. If decision is deny / ask, emit accordingly and exit.
//   3. If decision is allow AND the tool matches a vendor pattern (e.g.
//      Bash.gh, curl github.com), request a short-lived ACP-issued scoped
//      token from /api/v1/scoped-tokens, then mutate the Bash command to
//      prefix the token as an env var (`GH_TOKEN=<acp_token> gh ...`).
//      The user's local long-lived PAT is never read or used by the agent.
//   4. If the user hasn't connected the provider, emit deny with a clickable
//      connect URL so they can complete OAuth without leaving the IDE.
//   5. If the scoped-token endpoint isn't enabled (404), pass through —
//      existing local-credential workflows continue unchanged.
//
// Three distinct deny categories — keep the prefixes distinct so a user
// can tell at-a-glance whether a tool was blocked because policy denied
// it, because the gateway returned an error (auth, 5xx), or because we
// couldn't reach the gateway at all:
//   "[ACP] Denied by policy: ..."                    (policy said no)
//   "[ACP] Gateway unreachable (...) — ... blocked"  (unattended tier, fail-closed)
//   "[ACP] ⚠ UNGOVERNED: gateway unreachable"        (interactive lapse — proceeded, logged)
//   "[ACP] ⚠ KEY REJECTED (HTTP 401/403)"             (interactive, bad key — proceeded, logged)
//   "[ACP] Key rejected (HTTP 401/403) — ... blocked" (unattended tier, bad key)
//
// Phase 1 of cross-arch credential brokering — see
// gatewaystack-connect/docs/cross-arch-governance-strategy.md (parent
// epic gatewaystack-connect#114, this work tracked at gatewaystack-connect#115).
//
// Unreachability posture (#385, decided 2026-07-21; ported from
// claude-code-acp-plugin in 0.6.5 — before that, this file's header claimed
// fail-open while the code failed closed on every tier):
//   interactive  → fail OPEN, loudly — "[ACP] ⚠ UNGOVERNED" + ~/.acp/lapse.log
//   subagent/background/api → stay fail-CLOSED (nobody is watching)
// A machine that has never had an answer from ACP (no ~/.acp/first-contact)
// proceeds on every tier instead, with a "not protected yet" notice at most
// every 10 minutes and a lapse.log line, unless the operator chose to fail
// closed (ACP_FAIL_MODE=closed or ~/.acp/failmode). After the first answer the
// posture above applies unchanged.
// Policy denies are unaffected — this only governs what happens when the
// policy cannot be ASKED at all.
// Fails OPEN on /api/v1/scoped-tokens errors by default — server-side
// per-tenant policy can flip this to fail-closed. The plugin currently
// always fails open on token-request errors and surfaces a stderr warning;
// future versions will respect the server's `scopedTokensFailMode` policy.

import { readFileSync, appendFileSync, accessSync, mkdirSync, writeFileSync, lstatSync, statSync, openSync, fstatSync, closeSync, writeSync, unlinkSync, fchmodSync, renameSync, constants } from "fs";
import { homedir } from "os";
import { join, isAbsolute } from "path";

// Data-plane base. Vendor egress proxying (e.g. GH_HOST → /api/v3) must
// stay on the main gateway — those routes are not served by the
// control-plane service.
const ACP_API =
  process.env.ACP_API_BASE || "https://api.agenticcontrolplane.com";

// Control-plane base for hook decisions + scoped-token exchange
// (gatewaystack-connect#246). These have a 4s budget and go to a dedicated
// service so they never queue behind model-proxy streams. Falls back to
// ACP_API_BASE for self-hosted single-service deployments. The run.app URL
// is Cloud Run's stable service address; a branded alias
// (govern.agenticcontrolplane.com) may replace it in a future release.
const ACP_GOVERN =
  process.env.ACP_GOVERN_BASE ||
  process.env.ACP_API_BASE ||
  "https://govern.agenticcontrolplane.com";

const PLUGIN_VERSION = "0.8.1";

// Identifies the calling client to the server (per-client policy routing).
// Each client's hooks.json sets this env var at invocation time:
// "claude-code-plugin", "cursor", "codex", etc. Falls back to
// codex-plugin: this is the Codex adapter, so a missing env must never
// declare itself a different client.
const ACP_CLIENT = process.env.ACP_CLIENT || "codex-plugin";

// Never-connected rule. ~/.acp/first-contact is written once, the first time
// the policy check returns a verdict, and never rewritten; every ACP hook on
// the machine shares it. While it is absent, an outage lets every tier proceed
// with a notice (a proxy or firewall that has always blocked ACP must not
// block every unattended run from the first minute). An operator who chose to
// fail closed keeps that choice.
const ACP_DIR = join(homedir(), ".acp");
const FIRST_CONTACT_FILE = "first-contact";
const NOT_PROTECTED_NOTICE_MS = 10 * 60 * 1000;

// True only when <dir>/first-contact is cleanly absent. Any other error reads as "connected".
function neverConnected(dir) {
  try { lstatSync(join(dir, FIRST_CONTACT_FILE)); return false; }
  catch (e) { return e?.code === "ENOENT"; }
}

// Called when the policy check returns a verdict. Writes once; never throws; never rewrites.
function markFirstContact(dir, client) {
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE));
    return;
  } catch (e) {
    if (e?.code !== "ENOENT") return;
  }
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, FIRST_CONTACT_FILE), JSON.stringify({ at: new Date().toISOString(), client }) + "\n", { flag: "wx" });
  } catch { /* already there, or not writable: never touch the call path */ }
}

// True when the notice should be shown now: at most once per 10 minutes per machine.
// Fails toward showing: an unwritable marker repeats the notice, it never hides it.
function claimNotProtectedNotice(dir, now = Date.now()) {
  const marker = join(dir, "notices", "not-protected");
  try {
    let last = 0;
    try { last = Date.parse(readFileSync(marker, "utf8").trim()) || 0; } catch { /* absent */ }
    if (last <= now && now - last < NOT_PROTECTED_NOTICE_MS) return false;
    mkdirSync(join(dir, "notices"), { recursive: true });
    writeFileSync(marker, new Date(now).toISOString());
    return true;
  } catch {
    return true;
  }
}

// Operator's explicit choice. Same read order as the other ACP hooks: env first, then the file.
// Here it only switches the never-connected rule off; the tier posture is unchanged.
function operatorFailClosed(dir, env = process.env) {
  const v = String(env.ACP_FAIL_MODE || "").trim().toLowerCase();
  if (v === "open" || v === "closed") return v === "closed";
  try { return readFileSync(join(dir, "failmode"), "utf8").trim().toLowerCase() === "closed"; }
  catch { return false; }
}

function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail));
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + "This call was not checked by ACP; it is listed in ~/.acp/lapse.log. "
    + "Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer."
    + (cert ? " The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate." : "");
}

// Reason text for a failed policy check: the timeout or fallback text, plus the
// system error code when there is one ("fetch failed" alone tells the user
// nothing; "fetch failed: SELF_SIGNED_CERT_IN_CHAIN" does).
function failureDetail(err, timeoutText, fallback = "network error") {
  if (err?.name === "AbortError" || err?.name === "TimeoutError") return timeoutText;
  const msg = err?.message || fallback;
  const code = err?.cause?.code;
  return typeof code === "string" && !msg.includes(code) ? `${msg}: ${code}` : msg;
}

// Harness quirk switch. Codex adopted Claude Code's hook wire format but
// its parser only ACTS on permissionDecision "deny" — "ask" and
// updatedInput are rejected, which marks the hook run FAILED and lets the
// tool call proceed (fail-open on exactly the calls that needed review).
// We therefore (a) always map ask → deny with the approval link in the
// message (approve on the dashboard, re-run, the grant admits it) and, under codex,
// (b) skip updatedInput vendor-token injection. The Codex plugin's
// hooks.json sets ACP_HARNESS=codex.
const HARNESS = process.env.ACP_HARNESS || "claude-code";

// 200 KB ceiling on the tool_output payload we send to the backend. Matches
// the backend's scan ceiling.
const POST_HOOK_PAYLOAD_CEILING = 200 * 1024;

// Hostname-only form of ACP_API for env-var injection (e.g. GH_HOST).
// gh CLI accepts hostnames, not URLs — strip protocol + trailing slash.
const ACP_HOST = ACP_API.replace(/^https?:\/\//, "").replace(/\/$/, "");

// Network route for every call to ACP: acpFetch(url, init) is the bare
// fetch(url, init) unless HTTPS_PROXY / ~/.acp/network.json configure a proxy
// or an extra CA file. Copy of lib/acp-net.mjs (minus its imports and
// `export`), inlined so this hook stays one self-contained file;
// test/proxy-tunnel.test.mjs checks the two match.
// acp-net:begin
// How long the proxy gets to accept the TCP connection before the request
// goes direct instead.
const NET_PROXY_CONNECT_MS = 1000;
// Once connected, the proxy has until this share of the caller's budget
// (from the start of the request) to answer the CONNECT.
const NET_PROXY_ANSWER_SHARE = 0.5;
// The budget assumed when a caller passes none: the per-request timeout most
// of the hook's calls to ACP use.
const NET_DEFAULT_BUDGET_MS = 4000;
// After a proxy failure, when ACP answered the direct attempt, go direct for this long.
const NET_PROXY_SKIP_MS = 60_000;
const NET_SKIP_FILE = "proxy-skip.json";
const NET_SKIP_MAX_BYTES = 4096;
// An error body longer than this is not read for ACP's JSON shape.
const NET_SHAPE_MAX_BYTES = 64 * 1024;

// Proxies (by label) that could not be reached in this process. A retry then
// goes direct at once instead of spending another second of its budget.
const netProxyDown = new Set();

// A file larger than this is not read: a certificate bundle (or network.json)
// is far smaller, and a synchronous read of a huge file would stall the hook
// past its own timeout.
const NET_CA_MAX_BYTES = 4 * 1024 * 1024;

function netAbortError() {
  const e = new Error("This operation was aborted");
  e.name = "AbortError";
  return e;
}

function netBareHost(hostname) {
  return String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
}

// A file that decides where the hook connects or what it trusts must be owned
// by this user or root and not writable by group or others (POSIX only).
function netTrustedFile(st) {
  if (typeof process.getuid !== "function") return true;
  const uid = process.getuid();
  return (st.uid === uid || st.uid === 0) && (st.mode & 0o022) === 0;
}

// A file ignored for its owner or mode is named on stderr (once per process),
// so a proxy or CA saved with loose permissions is not dropped without a word.
const netWarned = new Set();
function netWarnIgnored(path) {
  if (netWarned.has(path)) return;
  netWarned.add(path);
  // The path comes from a file on disk: no control characters reach the terminal.
  // C0/C1 controls (newline, escape) and the Unicode line/paragraph separators become "?".
  const shown = Array.from(String(path), (c) => {
    const n = c.codePointAt(0);
    return n < 0x20 || (n >= 0x7f && n <= 0x9f) || n === 0x2028 || n === 0x2029 ? "?" : c;
  }).join("");
  try {
    process.stderr.write(`[acp] ignoring ${shown}: it must be owned by you and not writable by group or others (chmod 600 fixes this)\n`);
  } catch { /* stderr closed */ }
}

// Reads `path` through one file descriptor, so the file that was checked is
// the file that is read. null when it is not a regular file, is over the size
// cap, is not the file `expect` (an lstat result) described, or is not trusted.
function netReadTrusted(path, expect) {
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_CA_MAX_BYTES) return null;
    if (expect && (st.dev !== expect.dev || st.ino !== expect.ino)) return null;
    if (!netTrustedFile(st)) { netWarnIgnored(path); return null; }
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

// "http://user:pass@host:port" -> { host, port, auth, label }, or null when
// empty, malformed, or not an http:// proxy. `label` never carries credentials.
function parseProxy(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const text = raw.trim();
  try {
    const u = new URL(text.includes("://") ? text : `http://${text}`);
    if (u.protocol !== "http:" || !u.hostname) return null;
    const host = netBareHost(u.hostname);
    const port = Number(u.port) || 80;
    const auth = u.username
      ? "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")
      : null;
    return { host, port, auth, label: `${host}:${port}` };
  } catch {
    return null;
  }
}

// NO_PROXY: comma-separated; "*" matches everything; an entry matches the
// host itself and its subdomains; an optional ":port" must match too.
function noProxyMatch(hostname, port, noProxy) {
  if (typeof noProxy !== "string" || noProxy.trim() === "") return false;
  const host = netBareHost(hostname);
  for (const part of noProxy.split(",")) {
    let entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    let entryPort = "";
    const m = entry.match(/^([^:]*|\[.*\]):(\d+)$/);
    if (m) { entry = m[1]; entryPort = m[2]; }
    entry = netBareHost(entry).replace(/^\*?\./, "");
    if (!entry) continue;
    if (entryPort && entryPort !== String(port)) continue;
    if (host === entry || host.endsWith(`.${entry}`)) return true;
  }
  return false;
}

// ~/.acp/network.json -> { proxy, caFile }. Anything unexpected (missing,
// not a regular file, writable by others, bad JSON, relative caFile) reads
// as "not configured".
function readNetworkFile(dir) {
  try {
    const p = join(dir, "network.json");
    const st = lstatSync(p);
    if (!st.isFile()) return { proxy: null, caFile: null };
    const text = netReadTrusted(p, st);
    if (text === null) return { proxy: null, caFile: null };
    const j = JSON.parse(text);
    if (!j || typeof j !== "object" || Array.isArray(j)) return { proxy: null, caFile: null };
    return {
      proxy: typeof j.proxy === "string" && j.proxy.trim() ? j.proxy.trim() : null,
      caFile: typeof j.caFile === "string" && isAbsolute(j.caFile) ? j.caFile : null,
    };
  } catch {
    return { proxy: null, caFile: null };
  }
}

function netPickEnv(env, names) {
  for (const n of names) {
    const v = env?.[n];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile, dir }
function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
    dir,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path, dir }.
function routeFor(url, net) {
  let u;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
    dir: net.dir ?? null,
  };
}

async function netLoadCa(route) {
  if (!route.caFile) return undefined; // Node's own trust list, NODE_EXTRA_CA_CERTS included
  const tls = await import("node:tls");
  const ca = [...tls.rootCertificates];
  for (const f of [route.extraCaFile, route.caFile]) {
    if (!f) continue;
    try {
      // caFile must pass the owner/mode check: if others can change it, it is not trusted.
      // Either file: regular files of bundle size only, never a FIFO or device.
      let text = null;
      if (f === route.caFile) text = netReadTrusted(f);
      else {
        const st = statSync(f);
        if (st.isFile() && st.size <= NET_CA_MAX_BYTES) text = readFileSync(f, "utf8");
      }
      if (text !== null) ca.push(text);
    } catch { /* unreadable: keep the rest */ }
  }
  return ca;
}

// Identifies the network.json in force: a skip recorded under another one
// does not apply.
function netFileKey(dir) {
  try {
    const s = lstatSync(join(dir, "network.json"));
    return `${s.mtimeMs}:${s.size}:${s.ino}`;
  } catch {
    return "none";
  }
}

// True when the proxy-skip file says to go direct past `label` at time `now`.
// Only a small regular file is read (no symlink, FIFO or device), and only
// when it passes the same owner/mode check as network.json (this hook writes
// it 0600, so it always does on a normal install). Never throws.
function netSkipActive(dir, label, now) {
  if (!dir) return false;
  let fd = null;
  try {
    const p = join(dir, NET_SKIP_FILE);
    if (!lstatSync(p).isFile()) return false;
    fd = openSync(p, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_SKIP_MAX_BYTES || !netTrustedFile(st)) return false;
    const j = JSON.parse(readFileSync(fd, "utf8"));
    return !!j && j.proxy === label && j.network === netFileKey(dir) &&
      typeof j.until === "number" && now < j.until && j.until - now <= NET_PROXY_SKIP_MS;
  } catch {
    return false;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
  }
}

// Records the skip, owner-only. Written to a new temp file in the same
// directory (O_EXCL, so nothing planted there is opened) and renamed over
// the target, so a link at the target is replaced, never written through.
// Best-effort: a failure leaves no skip and removes the temp file. Never throws.
function netSkipStart(dir, label, now) {
  if (!dir) return;
  let fd = null;
  let tmp = null;
  try {
    tmp = join(dir, `${NET_SKIP_FILE}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try { fchmodSync(fd, 0o600); } catch { /* best-effort */ }
    writeSync(fd, JSON.stringify({ proxy: label, until: now + NET_PROXY_SKIP_MS, network: netFileKey(dir) }));
    closeSync(fd);
    fd = null;
    renameSync(tmp, join(dir, NET_SKIP_FILE));
    tmp = null;
  } catch {
    /* best-effort */
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
    if (tmp !== null) try { unlinkSync(tmp); } catch { /* never created */ }
  }
}

function netSkipEnd(dir) {
  if (!dir) return;
  try { unlinkSync(join(dir, NET_SKIP_FILE)); } catch { /* none to end */ }
}

// True when a direct answer came from ACP: a 2xx, or a body that is a JSON
// object with `ok` false, a `decision` of deny or ask, or a string `reason`,
// `error` or `code`. Reads at most NET_SHAPE_MAX_BYTES of a clone (more = not
// ACP's), so the caller still gets the whole body. Never throws.
async function netFromAcp(res) {
  if (res.ok) return true;
  let reader = null;
  try {
    if (Number(res.headers.get("content-length")) > NET_SHAPE_MAX_BYTES) return false;
    const body = res.clone().body;
    if (!body) return false;
    reader = body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > NET_SHAPE_MAX_BYTES) return false;
      chunks.push(value);
    }
    reader = null;
    const j = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return !!j && typeof j === "object" && !Array.isArray(j) &&
      (j.ok === false || j.decision === "deny" || j.decision === "ask" ||
        ["reason", "error", "code"].some((k) => typeof j[k] === "string"));
  } catch {
    return false;
  } finally {
    // Stop reading the clone; the caller's copy is unaffected.
    if (reader) reader.cancel().catch(() => {});
  }
}

// Resolves to the tunnel socket once the proxy answers 2xx. `answerBy` is the
// clock time by which the CONNECT must be answered.
function netProxyConnect(http, route, signal, answerBy) {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    let timer = null;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const giveUp = (what) => {
      req.destroy();
      const e = new Error(`proxy ${route.proxy.label} ${what}`);
      e.proxyUnreachable = true;
      finish(reject, e);
    };
    timer = setTimeout(() => giveUp("did not accept the connection"), Math.max(0, Math.min(NET_PROXY_CONNECT_MS, answerBy - Date.now())));
    req.once("socket", (s) => {
      s.once("connect", () => {
        if (done) return;
        clearTimeout(timer);
        timer = setTimeout(() => giveUp("did not answer"), Math.max(0, answerBy - Date.now()));
      });
    });
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("connect", (res, socket, head) => {
      if (res.statusCode < 200 || res.statusCode > 299) {
        socket.destroy();
        const e = new Error(`proxy ${route.proxy.label} refused the connection (HTTP ${res.statusCode})`);
        e.proxyRefused = true;
        finish(reject, e);
        return;
      }
      if (head && head.length) socket.unshift(head);
      finish(resolve, socket);
    });
    req.once("error", (err) => {
      const e = new Error(`proxy ${route.proxy.label} unreachable (${err?.code || err?.message || "error"})`);
      e.proxyUnreachable = true;
      finish(reject, e);
    });
    // The signal may have fired between steps, when no listener was attached.
    if (signal?.aborted) { onAbort(); return; }
    req.end();
  });
}

function netTlsConnect(tls, isIP, route, rawSocket, ca, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: route.host, port: route.port,
      ...(isIP(route.host) ? {} : { servername: route.host }),
      ...(rawSocket ? { socket: rawSocket } : {}),
      ...(ca ? { ca } : {}),
      ALPNProtocols: ["http/1.1"],
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { socket.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => finish(resolve, socket));
    socket.once("error", (err) => {
      socket.destroy();
      finish(reject, new Error(`secure connection to ${route.host} failed (${err?.code || err?.message || "error"})`));
    });
    if (signal?.aborted) onAbort();
  });
}

function netRequest(http, socket, init, route, signal) {
  return new Promise((resolve, reject) => {
    const headers = {};
    const given = init.headers ?? {};
    const pairs = typeof given.entries === "function" && typeof given.get === "function" ? [...given.entries()] : Object.entries(given);
    for (const [k, v] of pairs) headers[k] = String(v);
    const body = init.body == null ? null : Buffer.from(String(init.body), "utf8");
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(body.length);
    const req = http.request({
      host: route.host, port: route.port, defaultPort: 443,
      method: init.method || "GET", path: route.path, headers,
      // No `agent` key here: Node uses createConnection only when no agent is
      // set (agent: false would make a new agent that dials the host itself).
      createConnection: () => socket,
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("error", (err) => finish(reject, new Error(`request to ${route.host} failed (${err?.code || err?.message || "error"})`)));
    req.once("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.once("error", (err) => finish(reject, new Error(`response from ${route.host} failed (${err?.code || err?.message || "error"})`)));
      res.once("end", () => {
        const code = Number(res.statusCode);
        const status = code >= 200 && code <= 599 ? code : 502;
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          try { if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : String(v)); } catch { /* skip a header fetch would reject */ }
        }
        const payload = status === 204 || status === 205 || status === 304 ? null : Buffer.concat(chunks);
        let response;
        try { response = new Response(payload, { status, statusText: res.statusMessage || "", headers: h }); }
        catch { response = new Response(payload, { status, headers: h }); }
        finish(resolve, response);
      });
    });
    if (signal?.aborted) { onAbort(); return; }
    req.end(body ?? undefined);
  });
}

// fetch-shaped: resolves to a real Response; rejects with an Error whose
// message says which hop failed, or with name "AbortError" when init.signal fires.
// Supports what the hook uses: method, headers, a string body, signal.
// `opts.budgetMs` is the caller's total time limit for this request (its
// abort timer), which sets the proxy's answer window; `opts.now` is the
// clock for the proxy-skip memory (tests).
async function tunnelFetch(url, init = {}, route, opts = {}) {
  const startedAt = Date.now();
  const budgetMs = Number(opts?.budgetMs) > 0 ? Number(opts.budgetMs) : NET_DEFAULT_BUDGET_MS;
  const now = typeof opts?.now === "function" ? opts.now : Date.now;
  const signal = init.signal;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  // Aborted while the modules or the CA file loaded: no listener saw it.
  if (signal?.aborted) throw netAbortError();
  let rawSocket = null;
  let proxyNote = "";
  let skipping = false;
  if (route.proxy) {
    if (netSkipActive(route.dir, route.proxy.label, now())) {
      skipping = true;
      proxyNote = `proxy ${route.proxy.label} failed recently and is skipped`;
    } else {
      try {
        if (netProxyDown.has(route.proxy.label)) {
          const e = new Error(`proxy ${route.proxy.label} unreachable (earlier attempt)`);
          e.proxyUnreachable = true;
          throw e;
        }
        const answerMs = Math.min(budgetMs, Math.max(NET_PROXY_CONNECT_MS, budgetMs * NET_PROXY_ANSWER_SHARE));
        rawSocket = await netProxyConnect(http, route, signal, startedAt + answerMs);
      } catch (err) {
        // The caller gave up: report that. The proxy could not be reached (off
        // the office network), did not answer in time, or refused the tunnel
        // (it does not carry this host): go direct once with what is left of
        // the budget. If that fails too, the error names both.
        if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
        if (err.proxyUnreachable) netProxyDown.add(route.proxy.label);
        proxyNote = err.message;
      }
    }
  }
  if (!proxyNote) {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  }
  // One direct attempt after a proxy failure (or while the proxy is skipped).
  let res;
  try {
    res = route.caFile
      ? await netRequest(http, await netTlsConnect(tls, net.isIP, route, null, ca, signal), init, route, signal)
      : await fetch(url, init);
  } catch (direct) {
    netSkipEnd(route.dir);
    if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
    throw new Error(`${proxyNote}; direct connection also failed (${direct?.cause?.code || direct?.message || "error"})`);
  }
  // Skip the proxy only once ACP itself has answered directly; any other
  // answer ends a skip, so the next call tries the proxy again.
  const fromAcp = await netFromAcp(res);
  if (!fromAcp) netSkipEnd(route.dir);
  else if (!skipping) netSkipStart(route.dir, route.proxy.label, now());
  // Off the proxy, a 401/403 that is not ACP's may be a firewall's block
  // page, not ACP rejecting the key: report it as a failed connection.
  if ((res.status === 401 || res.status === 403) && !fromAcp) {
    throw new Error(`${proxyNote}; direct connection got HTTP ${res.status} that is not from ACP`);
  }
  return res;
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.budgetMs` is the
// caller's time limit for the request (see tunnelFetch). `opts.env` /
// `opts.dir` are for callers that carry their own environment or ~/.acp
// location, and tests; `opts.now` is for tests.
let netCached;
function acpFetch(url, init, opts) {
  let route = null;
  try {
    const own = opts && (opts.env !== undefined || opts.dir !== undefined);
    const net = own ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork());
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route, opts);
}
// acp-net:end

// Phase 1+2 (cross-arch broker, gatewaystack-connect#114):
// Vendor patterns map matched Bash commands to a (provider, env-var,
// optional proxy-host) triple. Inlined here so govern.mjs is a single
// self-contained file that works in any install layout. Canonical copy
// also lives in lib/vendor-patterns.mjs for the test suite — keep both
// in sync.
//
// hostVar / hostValue (added in v0.6.0): when present, the rewritten
// command sets that env var to redirect the upstream tool through ACP's
// egress proxy. For gh CLI: GH_HOST=<acp-host> → gh routes to
// https://<acp-host>/api/v3/* (GitHub Enterprise URL convention) where
// ACP's proxy at /api/v3 verifies the scoped token and forwards to
// api.github.com with the user's real OAuth credential. Calls without
// hostVar/hostValue (curl, git push) issue a scoped token but the call
// still goes direct to the vendor with the token; in those cases the
// scoped token is only auditable, not actually validating against the
// proxy. Future versions will rewrite curl URLs too.
const VENDOR_PATTERNS = [
  // GitHub — gh CLI (full proxy: GH_HOST + GH_ENTERPRISE_TOKEN).
  // gh maps GH_TOKEN to github.com only; for any non-github.com host
  // (which an ACP-routed call is, by design) gh requires
  // GH_ENTERPRISE_TOKEN. Using the wrong env var causes gh to fall back
  // to its config-stored token, which is usually a stale acp_st_* from
  // a prior session — leading to 400 Bad Request from the gateway.
  {
    regex: /^gh(\s|$)/,
    provider: "github",
    envVar: "GH_ENTERPRISE_TOKEN",
    hostVar: "GH_HOST",
    hostValue: ACP_HOST,
  },
  // GitHub — direct REST via curl (token-only injection; proxy rewrite
  // would require URL substitution, deferred to a follow-up)
  { regex: /^curl\s+(.*\s)?(https?:\/\/)?api\.github\.com/, provider: "github", envVar: "GH_TOKEN" },
  // GitHub — git push over HTTPS (token-only injection)
  { regex: /^git\s+push\s+https:\/\/github\.com\//, provider: "github", envVar: "GH_TOKEN" },
];

function detectVendor(toolName, toolInput) {
  if (toolName !== "Bash") return null;
  const cmd = (toolInput?.command ?? "").toString().trim();
  if (!cmd) return null;
  for (const p of VENDOR_PATTERNS) {
    if (p.regex.test(cmd)) return p;
  }
  return null;
}

function readToken() {
  if (process.env.ACP_BEARER_TOKEN) return process.env.ACP_BEARER_TOKEN;
  try {
    return readFileSync(join(homedir(), ".acp", "credentials"), "utf8").trim();
  } catch {
    return null;
  }
}

const token = readToken();
if (!token) process.exit(0);

let input;
try {
  // Read stdin as a stream. readFileSync("/dev/stdin") throws EAGAIN on
  // Linux when the parent hands over a non-blocking pipe (Node's own
  // child_process does), which made the hook exit silently there.
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
} catch {
  process.exit(0);
}

const headers = {
  Authorization: `Bearer ${token}`,
  "Content-Type": "application/json",
  "X-GS-Client": `${ACP_CLIENT}/${PLUGIN_VERSION}`,
};

function resolveAgentTier() {
  const mode = input.permission_mode;
  if (mode === "auto") return "subagent";
  if (mode === "bypassPermissions") return "background";
  return "interactive";
}

// #1518 attended signal. The one honest runtime signal Codex gives is the
// payload's permission_mode: bypassPermissions / dontAsk / never mean nobody
// answers a prompt. Sent only when the mode is a non-empty string. No
// native_ask capability: Codex RUNS the tool on "ask", so ask stays → deny.
const UNATTENDED_MODES = ["bypassPermissions", "dontAsk", "never"];
function attendedSignal() {
  const mode = input.permission_mode;
  if (typeof mode !== "string" || mode === "") return undefined;
  return { claim: !UNATTENDED_MODES.includes(mode), source: "permission_mode", mode };
}

// True the first time the workspace-deleted notice is asked for in a session,
// false after (gatewaystack-connect#1693, ported from claude-code-acp-plugin
// 0.29.3). With no session id, at most once per 24h via a timestamp marker.
// Fails toward showing the notice: an unwritable marker means it repeats,
// not vanishes.
const DELETED_NOTICE_DIR = join(homedir(), ".acp", "notices");
const DELETED_NOTICE_WINDOW_MS = 24 * 60 * 60 * 1000;
function firstDeletedNoticeThisSession(sessionId) {
  const id = String(sessionId ?? "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
  try {
    mkdirSync(DELETED_NOTICE_DIR, { recursive: true });
    if (!id || id === "unknown") {
      const marker = join(DELETED_NOTICE_DIR, "workspace-deleted.no-session");
      let last = 0;
      try { last = Date.parse(readFileSync(marker, "utf8").trim()) || 0; } catch { /* absent */ }
      if (Date.now() - last < DELETED_NOTICE_WINDOW_MS) return false;
      writeFileSync(marker, new Date().toISOString());
      return true;
    }
    writeFileSync(join(DELETED_NOTICE_DIR, `workspace-deleted.${id}`), new Date().toISOString(), { flag: "wx" });
    return true;
  } catch (e) {
    return e?.code !== "EEXIST";
  }
}

// Gateway reason text reaches the person's terminal (systemMessage) and the
// model (permissionDecisionReason). Keep it to printable text: drop ANSI /
// OSC escape sequences (colour, cursor moves, disguised hyperlinks, title
// changes), other C0/C1 control characters except newline and tab, and
// invisible zero-width / bidirectional-override characters that can make
// the shown text differ from what is really there. A runaway reason is cut
// in the middle, keeping the end, where the console link sits. Anything
// that is not a non-empty string after cleaning becomes `fallback`.
const REASON_MAX_CHARS = 4000;
const REASON_TAIL_CHARS = 1000;
// Built from code points so the source stays plain ASCII.
const REASON_STRIP_RANGES = [
  [0x00, 0x08], [0x0b, 0x1f], [0x7f, 0x9f],   // C0 (keeps \t \n), DEL, C1
  [0x200b, 0x200f],                           // zero-width, LRM/RLM
  [0x2028, 0x2029],                           // line / paragraph separator
  [0x202a, 0x202e], [0x2066, 0x2069],         // bidi embeddings, overrides, isolates
  [0x2060, 0x2064], [0xfeff, 0xfeff],         // word joiner, invisible operators, BOM
];
const REASON_STRIP = new RegExp(
  "[" + REASON_STRIP_RANGES.map(([a, b]) => String.fromCharCode(a) + "-" + String.fromCharCode(b)).join("") + "]",
  "g",
);
// An unpaired UTF-16 surrogate would be written as a lone \udXXX escape,
// which a strict JSON parser on the harness side can reject (and a rejected
// hook output may let the tool run). Replace each with U+FFFD. In /u mode
// \p{Surrogate} matches only unpaired halves; a regex keeps this working on
// Node versions without String.prototype.toWellFormed.
const LONE_SURROGATE = /\p{Surrogate}/gu;
const REPLACEMENT_CHAR = String.fromCharCode(0xfffd);
function cleanReason(raw, fallback) {
  if (typeof raw !== "string") return fallback;
  const s = raw
    .replace(LONE_SURROGATE, REPLACEMENT_CHAR)
    // OSC: ends at BEL or ST; an unterminated one stops at the next newline
    // or ESC so it cannot swallow the lines after it (the console link).
    .replace(/\x1b\][^\x07\x1b\n]*(?:\x07|\x1b\\)?/g, "")
    // CSI: introducer, parameters, intermediates and a required final byte.
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\r\n?/g, "\n")
    // Any ESC still left (lone, or an unfinished sequence) goes by itself
    // here, with the other control characters; the text after it stays.
    .replace(REASON_STRIP, "");
  if (!s.trim()) return fallback;
  // Array.from splits by code point, so the cut never separates a pair.
  const cp = Array.from(s);
  if (cp.length <= REASON_MAX_CHARS) return s;
  const marker = "\n[... reason shortened ...]\n";
  const head = REASON_MAX_CHARS - REASON_TAIL_CHARS - marker.length;
  return cp.slice(0, head).join("") + marker + cp.slice(-REASON_TAIL_CHARS).join("");
}

/* ------------------------------------------------------------------ */
/* Scoped-token request (Phase 1 cross-arch broker)                    */
/* ------------------------------------------------------------------ */

async function requestScopedToken(provider) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await acpFetch(`${ACP_GOVERN}/api/v1/scoped-tokens`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        provider,
        ttlSeconds: 600,
        reason: `${ACP_CLIENT} ${input.tool_name ?? "unknown"} in session ${input.session_id ?? "unknown"}`,
      }),
      signal: controller.signal,
    }, { budgetMs: 4000 });
    clearTimeout(timeout);
    if (res.status === 404) return { passThrough: true };
    if (res.status === 409) {
      const body = await res.json().catch(() => ({}));
      return {
        needsConnect: true,
        provider,
        connectUrl: body.connectUrl,
      };
    }
    if (!res.ok) {
      return { fail: true, status: res.status };
    }
    const body = await res.json().catch(() => null);
    if (!body || typeof body.token !== "string") {
      return { fail: true, status: res.status, reason: "malformed_response" };
    }
    return { token: body.token, expiresAt: body.expiresAt };
  } catch (err) {
    clearTimeout(timeout);
    return {
      fail: true,
      reason: err && err.name === "AbortError" ? "timeout" : (err?.message ?? "network_error"),
    };
  }
}

/* ------------------------------------------------------------------ */
/* PreToolUse                                                          */
/* ------------------------------------------------------------------ */

async function handlePreToolUse() {
  const body = JSON.stringify({
    tool_name: input.tool_name,
    tool_input: input.tool_input,
    session_id: input.session_id,
    call_id: input.tool_use_id,
    cwd: input.cwd,
    hook_event_name: "PreToolUse",
    agent_tier: resolveAgentTier(),
    permission_mode: input.permission_mode,
    attended: attendedSignal(),
  });

  // Three distinct deny categories — distinguishable at-a-glance.
  // A policy deny (how a hold arrives on Codex) carries the gateway's reason,
  // console link included, in both fields: Codex shows systemMessage to the
  // person only and hands permissionDecisionReason to the model as well.
  // The reason is passed through as written — no wrapping or HTML escaping —
  // except that cleanReason drops terminal escape sequences and invisible
  // control / direction characters, and caps a runaway length.
  // A reason can be several KB of multi-byte text, written twice; on a pipe
  // that is asynchronous (macOS), exiting straight after write() cuts the
  // JSON short, and unparseable hook output may let the tool run. So exit
  // only once the write has flushed. Every caller returns right after this.
  function denyWithReason(text) {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: text },
      systemMessage: text,
    }), () => process.exit(0));
  }
  function denyByPolicy(reason) {
    denyWithReason(`[ACP] Denied by policy: ${cleanReason(reason, "policy did not return a reason")}`);
  }
  // Unreachability posture (#385, decided 2026-07-21): fail-open is the
  // universal default and every lapse is LOUD (never-brick). An ACP outage
  // must not freeze every governed interactive session at once — a human is
  // present to read the warning. Unattended tiers (subagent/background/api)
  // have nobody watching, so for them the block IS the safety net: they
  // stay fail-closed. Policy denies are unaffected — this is only about
  // not being able to ASK the policy.
  // True only when the never-connected lapse line was written and ~/.acp is writable.
  function logNeverConnected(tier, detail) {
    try {
      mkdirSync(ACP_DIR, { recursive: true });
      accessSync(ACP_DIR, constants.W_OK);
      appendFileSync(join(ACP_DIR, "lapse.log"),
        JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail, posture: "never-connected" }) + "\n");
      return true;
    } catch {
      return false;
    }
  }

  function failPostureOnOutage(detail) {
    const tier = resolveAgentTier();
    // Never had an answer from ACP on this machine: proceed on every tier,
    // loudly, unless the operator chose to fail closed. Once first-contact
    // exists this branch is never taken.
    // The call must be recorded, and ~/.acp must be writable so the first
    // verdict can ever mark the machine: if either fails, the machine could
    // stay "never connected" for good, so today's posture applies instead.
    if (!operatorFailClosed(ACP_DIR) && neverConnected(ACP_DIR) && logNeverConnected(tier, detail)) {
      const out = { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" } };
      if (claimNotProtectedNotice(ACP_DIR)) out.systemMessage = notProtectedMessage(detail);
      process.stdout.write(JSON.stringify(out));
      process.exit(0);
    }
    if (tier === "interactive") {
      // Lapse, loudly, and leave an audit trail ACP never saw.
      try {
        appendFileSync(join(homedir(), ".acp", "lapse.log"),
          JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail }) + "\n");
      } catch { /* the lapse log is best-effort — never block on it */ }
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" },
        systemMessage: `[ACP] ⚠ UNGOVERNED: gateway unreachable (${detail}) — call proceeded WITHOUT policy check. Lapse logged to ~/.acp/lapse.log; ACP has no record of this action.`,
      }));
      process.exit(0);
    }
    // Unattended tier: hold the line, say why honestly.
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny" },
      systemMessage: `[ACP] Gateway unreachable (${detail}) — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`,
    }));
    process.exit(0);
  }
  // A 401/403 is NOT the gateway being down — it is this machine's key being
  // revoked, mistyped, or from a deleted workspace. Reading it as "gateway
  // unreachable" left a user running ungoverned for hours believing it was
  // our outage. Same tier posture as an outage (interactive fails open,
  // unattended stays blocked), but the message names the cause and the fix.
  // `code: "workspace_deleted"`: the owner deleted the workspace on purpose —
  // say so once per session with how to remove ACP, then proceed silently.
  // (gatewaystack-connect#1693, ported from claude-code-acp-plugin 0.29.3.)
  function failPostureOnKeyRejected(status, code) {
    const tier = resolveAgentTier();
    const deleted = code === "workspace_deleted";
    const fix = deleted
      ? "The ACP workspace this machine was connected to has been deleted. To remove ACP from this machine: acp-uninstall (older installs without it: curl -sf https://agenticcontrolplane.com/uninstall.sh | bash). To keep using ACP, re-run the installer: curl -sf https://agenticcontrolplane.com/install.sh | bash"
      : "Fix: re-run the installer (curl -sf https://agenticcontrolplane.com/install.sh | bash) or create a key at https://cloud.agenticcontrolplane.com/settings/api-keys and save it: echo 'gsk_...' > ~/.acp/credentials";
    if (tier === "interactive") {
      try {
        mkdirSync(join(homedir(), ".acp"), { recursive: true });
        appendFileSync(join(homedir(), ".acp", "lapse.log"),
          JSON.stringify({ at: new Date().toISOString(), tool: input.tool_name, tier, detail: `key rejected (HTTP ${status})` }) + "\n");
      } catch { /* best-effort */ }
      if (deleted && !firstDeletedNoticeThisSession(input.session_id)) {
        process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" } }));
        process.exit(0);
      }
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" },
        systemMessage: `[ACP] ⚠ KEY REJECTED (HTTP ${status}): the key in ~/.acp/credentials is revoked or invalid — this call proceeded UNGOVERNED and unlogged, and every call will until it is fixed. ${fix}`,
      }));
      process.exit(0);
    }
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny" },
      systemMessage: `[ACP] Key rejected (HTTP ${status}) — the key in ~/.acp/credentials is revoked or invalid; ${tier} tier stays blocked until it is fixed. ${fix}`,
    }));
    process.exit(0);
  }
  function denyGatewayError(status, statusText, code) {
    if (status === 401 || status === 403) { failPostureOnKeyRejected(status, code); return; }
    const detail = statusText ? `HTTP ${status} ${statusText}` : `HTTP ${status}`;
    failPostureOnOutage(detail);
  }
  function denyUnreachable(detail) {
    failPostureOnOutage(detail || "network error");
  }
  function ask(reason) {
    // Codex has no ask semantic on the wire (see HARNESS note) and RUNS the
    // tool on "ask", so this always writes deny, whatever ACP_HARNESS says,
    // with the gateway's approval link so the human approves out-of-band
    // and the re-run passes under the grant.
    denyWithReason(
      "[ACP] This call needs a person's approval and Codex cannot ask from a hook, so it is blocked. " +
      `Approve it in the ACP console, then run it again.\n\n${cleanReason(reason, "approval required")}`
    );
  }

  // Step 1: policy check.
  //
  // Two attempts inside one budget, not one long one (gatewaystack-connect#690).
  // Confirmed 2026-08-13: a /govern/tool-use call took 4.635s and answered
  // HTTP 200 — an ALLOW — but the single 4s attempt had already aborted, and
  // at an unattended tier the fail-closed posture turned that allow into a
  // deny. Slow answers are cold starts, so the retry lands on a warm
  // instance. The split keeps the total under the harness hook timeout —
  // overrunning it would be killed mid-flight and denied with no reason.
  const FIRST_ATTEMPT_MS = Number(process.env.ACP_FIRST_ATTEMPT_MS) || 2200;
  const RETRY_ATTEMPT_MS = Number(process.env.ACP_RETRY_ATTEMPT_MS) || 1600;

  async function askPolicy(budgetMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), budgetMs);
    try {
      return await acpFetch(`${ACP_GOVERN}/govern/tool-use`, {
        method: "POST",
        headers,
        body,
        signal: controller.signal,
      }, { budgetMs });
    } finally {
      clearTimeout(timer);
    }
  }

  let policyAllowed = true;
  let res;
  try {
    try {
      res = await askPolicy(FIRST_ATTEMPT_MS);
    } catch {
      // Only a transport failure (abort / network) reaches here — fetch
      // resolves for every HTTP status, so a 429 or a policy deny is never
      // re-rolled. A second failure falls through to the fail posture.
      res = await askPolicy(RETRY_ATTEMPT_MS);
    }
    if (!res.ok) {
      // A 4xx carrying a deny or ask IS the verdict (a rate-limit deny is a
      // 429 with {decision, reason}), not an outage or a rejected key. A 4xx
      // without one goes to denyGatewayError. An "allow" on a 4xx is not a
      // verdict: an error status never lets a call through as checked.
      let code;
      if (res.status >= 400 && res.status < 500) {
        const errBody = await res.json().catch(() => null);
        code = typeof errBody?.code === "string" ? errBody.code : undefined;
        if (errBody?.decision === "deny" || errBody?.decision === "ask") {
          markFirstContact(ACP_DIR, `${ACP_CLIENT}/${PLUGIN_VERSION}`);
        }
        if (errBody?.decision === "deny") {
          denyByPolicy(errBody.reason || `denied (HTTP ${res.status})`);
          return;
        }
        if (errBody?.decision === "ask") {
          ask(errBody.reason || "approval required");
          return;
        }
      }
      denyGatewayError(res.status, res.statusText, code);
      return;
    }
    const data = await res.json();
    if (data?.decision === "allow" || data?.decision === "deny" || data?.decision === "ask") {
      markFirstContact(ACP_DIR, `${ACP_CLIENT}/${PLUGIN_VERSION}`);
    }
    if (data.decision === "deny") {
      denyByPolicy(data.reason || "policy did not return a reason");
      return;
    }
    if (data.decision === "ask") {
      ask(data.reason || "approval required");
      return;
    }
    // decision is allow (or unspecified) — continue to step 2.
    policyAllowed = true;
  } catch (err) {
    denyUnreachable(failureDetail(err, "request timed out twice", "network error"));
    return;
  }

  // Step 2 (Phase 1): if the tool matches a vendor pattern, request a
  // scoped token and inject it via updatedInput.command. The agent's
  // local PAT is never read; ACP brokers the credential.
  const vendor = detectVendor(input.tool_name, input.tool_input);
  if (!vendor || !policyAllowed) {
    process.exit(0);
  }

  // Codex rejects updatedInput (see HARNESS note) — attempting injection
  // would mark the hook failed and run the tool anyway, minus the token.
  // Skip cleanly; the local-credential workflow continues unchanged.
  if (HARNESS === "codex") {
    process.exit(0);
  }

  const tokenResult = await requestScopedToken(vendor.provider);

  // Feature flag off — pass through silently. Existing local-credential
  // workflow continues unchanged. This is the non-breaking opt-in path
  // for tenants that haven't enabled scopedTokensEnabled.
  if (tokenResult.passThrough) {
    process.exit(0);
  }

  // User hasn't connected the provider via OAuth yet. Emit a deny with
  // a clickable markdown link in the systemMessage so the agent or user
  // can complete OAuth in their browser without leaving Claude Code,
  // then retry. This is the load-bearing UX from gatewaystack-connect#115.
  if (tokenResult.needsConnect) {
    const url = tokenResult.connectUrl
      || `${ACP_API}/integrations/${vendor.provider}/start`;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny" },
      systemMessage:
        `[ACP] Connection required for ${vendor.provider}\n\n` +
        `Click to connect: ${url}\n\n` +
        `After authorizing in your browser, retry your request. ACP will issue a short-lived token bound to your account; your local credentials are not touched.`,
    }));
    process.exit(0);
  }

  // Scoped-token request failed (5xx, network, malformed). Default
  // fail-mode is OPEN — let the existing local-credential workflow
  // proceed rather than blocking on ACP infrastructure issues. Surface
  // a stderr warning so the issue is visible to the user / debugger.
  // Server-side per-tenant `scopedTokensFailMode` will flip this to
  // closed in a future release.
  if (tokenResult.fail) {
    process.stderr.write(
      `[ACP] Scoped-token request failed (${tokenResult.reason ?? `HTTP ${tokenResult.status}`}); falling back to local credentials for this call.\n`
    );
    process.exit(0);
  }

  // Success — inject the ACP-issued token via updatedInput.command.
  // Bash inherits the env var naturally when it executes the prefixed
  // command. For vendors with a `hostVar` (gh CLI: GH_HOST), also set
  // that to the ACP host so the upstream tool routes through ACP's
  // egress proxy at /api/v3/* (Phase 2). The agent's command keeps
  // working unchanged, but the call flows through ACP — credentials
  // never leave the gateway.
  if (tokenResult.token && input.tool_input?.command) {
    const original = String(input.tool_input.command);
    const envParts = [];
    if (vendor.hostVar && vendor.hostValue) {
      envParts.push(`${vendor.hostVar}=${vendor.hostValue}`);
    }
    envParts.push(`${vendor.envVar}=${tokenResult.token}`);
    const updated = `${envParts.join(" ")} ${original}`;
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "allow",
        updatedInput: { ...input.tool_input, command: updated },
      },
    }));
    process.exit(0);
  }

  // No token + no failure case — should be unreachable, but exit safely.
  process.exit(0);
}

/* ------------------------------------------------------------------ */
/* PostToolUse                                                         */
/* ------------------------------------------------------------------ */

const NOTICES_OFF = /^(off|0|false)$/i.test(process.env.ACP_SHADOW ?? "");

async function handlePostToolUse() {
  let outputStr = "";
  try {
    const out = input.tool_response ?? input.tool_output ?? input.output;
    if (typeof out === "string") outputStr = out;
    else if (out !== undefined && out !== null) outputStr = JSON.stringify(out);
  } catch {
    process.exit(0);
  }
  if (Buffer.byteLength(outputStr, "utf8") > POST_HOOK_PAYLOAD_CEILING) {
    outputStr = outputStr.slice(0, POST_HOOK_PAYLOAD_CEILING);
  }
  const body = JSON.stringify({
    tool_name: input.tool_name,
    tool_input: input.tool_input,
    tool_output: outputStr,
    session_id: input.session_id,
    call_id: input.tool_use_id,
    cwd: input.cwd,
    hook_event_name: "PostToolUse",
    agent_tier: resolveAgentTier(),
  });
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await acpFetch(`${ACP_GOVERN}/govern/tool-output`, { method: "POST", headers, body, signal: controller.signal }, { budgetMs: 4000 });
    clearTimeout(timeout);
    if (!res.ok) { process.exit(0); }
    const data = await res.json();
    // Gateway notices (cost advisories, shadow counterfactuals) ride the
    // `notice` field. Same contract as the Claude Code plugin: show it to the
    // person as systemMessage, never to the model; ACP_SHADOW=off silences it.
    // gatewaystack-connect#1334 — this plugin used to drop every notice.
    const lines = [];
    // Same cleaning as a PreToolUse reason: no escapes, control characters
    // or unpaired surrogates reach the terminal from gateway text.
    if (data.action === "redact" || data.action === "block") {
      lines.push(`[ACP] ${data.action === "block" ? "Blocked" : "Flagged"}: ${cleanReason(data.reason, "governance policy")}`);
    }
    const notice = cleanReason(data.notice, "").trim();
    if (!NOTICES_OFF && notice) {
      lines.push(Array.from(notice).slice(0, 2000).join(""));
    }
    if (lines.length) process.stdout.write(JSON.stringify({ systemMessage: lines.join("\n") }));
  } catch {
    // silent pass-through
  } finally { clearTimeout(timeout); }
  process.exit(0);
}

const hookEvent = typeof input.hook_event_name === "string" ? input.hook_event_name : "PreToolUse";
if (hookEvent === "PostToolUse") handlePostToolUse();
else handlePreToolUse();
