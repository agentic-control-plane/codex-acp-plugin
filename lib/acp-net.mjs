// Network route for calls to ACP.
//
// Default: the platform fetch, untouched. Only when a proxy or an extra CA
// file is configured does a request leave through the code below: an
// HTTPS-over-CONNECT tunnel built from node:http and node:tls (no
// dependencies), loaded lazily so the default path pays nothing for it.
//
// Sources, in order:
//   1. HTTPS_PROXY / https_proxy (NO_PROXY / no_proxy is honoured)
//   2. ~/.acp/network.json, written by the installer:
//      { "proxy": "http://host:port" | null, "caFile": "<abs path>" | null,
//        "source": "...", "writtenAt": "<ISO time>" }
// NODE_EXTRA_CA_CERTS is honoured by Node itself. When network.json names a
// caFile, its certificates are trusted in addition to Node's roots (and the
// NODE_EXTRA_CA_CERTS file, which Node drops once a custom list is passed).
//
// bin/govern.mjs carries a copy of everything below the imports (without
// `export`) between its acp-net:begin / acp-net:end markers, so the hook
// stays a single file. test/proxy-tunnel.test.mjs checks the two match.
import { readFileSync, lstatSync, statSync, openSync, fstatSync, closeSync, constants } from "fs";
import { homedir } from "os";
import { join, isAbsolute } from "path";

// How long the proxy gets to accept the CONNECT before the request goes
// direct instead (a laptop that left the office network still has the
// office proxy in network.json).
const NET_PROXY_CONNECT_MS = 1000;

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
export function parseProxy(raw) {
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
export function noProxyMatch(hostname, port, noProxy) {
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
export function readNetworkFile(dir) {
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

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile }
export function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path }.
export function routeFor(url, net) {
  let u;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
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

function netProxyConnect(http, route, signal) {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const timer = setTimeout(() => {
      req.destroy();
      const e = new Error(`proxy ${route.proxy.label} did not answer`);
      e.proxyUnreachable = true;
      finish(reject, e);
    }, NET_PROXY_CONNECT_MS);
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
export async function tunnelFetch(url, init = {}, route) {
  const signal = init.signal;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  // Aborted while the modules or the CA file loaded: no listener saw it.
  if (signal?.aborted) throw netAbortError();
  let rawSocket = null;
  let proxyNote = "";
  if (route.proxy) {
    try {
      if (netProxyDown.has(route.proxy.label)) {
        const e = new Error(`proxy ${route.proxy.label} unreachable (earlier attempt)`);
        e.proxyUnreachable = true;
        throw e;
      }
      rawSocket = await netProxyConnect(http, route, signal);
    } catch (err) {
      // The caller gave up: report that. The proxy could not be reached (off
      // the office network) or refused the tunnel (it does not carry this
      // host): go direct, once. If that fails too, the error names both.
      if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
      if (err.proxyUnreachable) netProxyDown.add(route.proxy.label);
      proxyNote = err.message;
      if (!route.caFile) {
        try { return await fetch(url, init); }
        catch (direct) {
          if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
          throw new Error(`${proxyNote}; direct connection also failed (${direct?.cause?.code || direct?.message || "error"})`);
        }
      }
    }
  }
  try {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  } catch (err) {
    if (proxyNote && err?.name !== "AbortError") throw new Error(`${proxyNote}; direct connection also failed (${err?.message || "error"})`);
    throw err;
  }
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.env` / `opts.dir`
// are for callers that carry their own environment or ~/.acp location, and tests.
let netCached;
export function acpFetch(url, init, opts) {
  let route = null;
  try {
    const net = opts ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork());
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route);
}
