// lib/acp-net.mjs: the network route for calls to ACP. With nothing
// configured it is the bare fetch; with a proxy and/or a CA file it tunnels
// through local stand-ins (test/_net-stubs.mjs).
// Run with: node --test test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, symlinkSync, chmodSync, copyFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, tunnelFetch, acpFetch,
} from "../lib/acp-net.mjs";
import {
  CERT, CERT_SKIP, startTlsGateway, startConnectProxy, startSilentProxy, refusedPort,
} from "./_net-stubs.mjs";

const NEEDS_CERT = { skip: CERT_SKIP };
const NEEDS_POSIX = { skip: typeof process.getuid === "function" ? false : "file owner and mode checks apply on POSIX systems only" };
const BODY = JSON.stringify({ a: "é" });

function makeInit(extra = {}) {
  return {
    method: "POST",
    headers: { Authorization: "Bearer gsk_test", "Content-Type": "application/json" },
    body: BODY,
    ...extra,
  };
}

function netDir(config) {
  const dir = mkdtempSync(join(tmpdir(), "acp-net-dir-"));
  if (config) {
    const p = join(dir, "network.json");
    writeFileSync(p, JSON.stringify({ source: "test", writtenAt: new Date().toISOString(), ...config }));
    chmodSync(p, 0o600); // as the installer writes it; the umask must not decide
  }
  return dir;
}

test("exports the module surface", () => {
  for (const fn of [parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, tunnelFetch, acpFetch]) {
    assert.equal(typeof fn, "function");
  }
});

test("1. proxy + caFile from network.json: tunnels through the proxy to the gateway", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 200, json: { decision: "allow" }, headers: { "x-acp-test": "tunnelled" } }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: CERT });

  const res = await acpFetch(`${gw.base}/govern/tool-use?probe=1`, makeInit(), { env: {}, dir });
  assert.equal(res.status, 200);
  assert.ok(res.ok);
  assert.equal(res.headers.get("x-acp-test"), "tunnelled");
  const data = await res.json();
  assert.equal(data.decision, "allow");

  assert.equal(proxy.connects.length, 1);
  assert.equal(proxy.connects[0].target, `localhost:${gw.port}`);
  assert.equal(proxy.connects[0].auth, undefined);

  assert.equal(gw.seen.length, 1);
  assert.equal(gw.seen[0].url, "/govern/tool-use?probe=1");
  assert.equal(gw.seen[0].method, "POST");
  assert.equal(gw.seen[0].headers.authorization, "Bearer gsk_test");
  assert.equal(gw.seen[0].body, BODY);
});

test("2. HTTPS_PROXY wins over the file, credentials go as Proxy-Authorization, a 4xx is a response", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 429, json: { decision: "deny" } }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: "http://127.0.0.1:1", caFile: CERT });
  const env = { HTTPS_PROXY: `http://us%40er:p%3Ass@127.0.0.1:${proxy.port}` };

  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env, dir });
  assert.equal(proxy.connects.length, 1);
  assert.equal(proxy.connects[0].auth, "Basic " + Buffer.from("us@er:p:ss").toString("base64"));
  assert.equal(res.status, 429);
  assert.equal(res.ok, false);
  assert.equal((await res.json()).decision, "deny");
});

test("3. NO_PROXY match goes direct, still trusting caFile", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: CERT });

  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: { NO_PROXY: "example.com, localhost" }, dir });
  assert.equal(res.status, 200);
  assert.equal(proxy.connects.length, 0);
  assert.equal(gw.seen.length, 1);
});

test("4. a proxy refusal (407/403) goes direct once; if that fails too, the error names both", NEEDS_CERT, async (t) => {
  for (const status of [407, 403]) {
    const gw = await startTlsGateway();
    const proxy = await startConnectProxy();
    t.after(() => { gw.close(); proxy.close(); });
    proxy.status = status;
    const dir = netDir({ proxy: proxy.url, caFile: CERT });

    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir });
    assert.equal(res.status, 200);
    assert.equal(proxy.connects.length, 1);
    assert.equal(gw.seen.length, 1);

    // A fresh ~/.acp: the direct 200 above started a proxy skip in `dir`.
    const port = await refusedPort();
    await assert.rejects(
      acpFetch(`https://localhost:${port}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: proxy.url, caFile: CERT }) }),
      (err) => {
        assert.match(err.message, new RegExp(`proxy 127\\.0\\.0\\.1:\\d+ refused the connection \\(HTTP ${status}\\); direct connection also failed`));
        assert.equal(err.httpStatus, undefined);
        return true;
      },
    );
    assert.equal(proxy.connects.length, 2);
  }
});

test("4b. a proxy refusal without caFile goes direct through the bare fetch", async (t) => {
  const proxy = await startConnectProxy();
  t.after(() => proxy.close());
  proxy.status = 407;
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url) => { calls.push(String(url)); return new Response("{}", { status: 200 }); };
  t.after(() => { globalThis.fetch = realFetch; });
  const res = await acpFetch("https://acp.example.test/govern/tool-use", makeInit(), { env: { HTTPS_PROXY: proxy.url }, dir: netDir(null) });
  assert.equal(res.status, 200);
  assert.deepEqual(calls, ["https://acp.example.test/govern/tool-use"]);
  assert.equal(proxy.connects.length, 1);
});

test("5. an unreachable proxy falls back to a direct connection", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  t.after(() => gw.close());
  const dir = netDir({ proxy: "http://127.0.0.1:1", caFile: CERT });

  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir });
  assert.equal(res.status, 200);
  assert.equal(gw.seen.length, 1);
});

test("6. init.signal aborting rejects with an AbortError", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => null);
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: CERT });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 150);
  t.after(() => clearTimeout(timer));

  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir }),
    (err) => {
      assert.equal(err.name, "AbortError");
      return true;
    },
  );
});

test("7. without caFile an untrusted certificate is refused", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: null });

  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
    (err) => {
      assert.match(err.message, /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/);
      return true;
    },
  );
  assert.equal(gw.seen.length, 0);
});

test("8. nothing configured is today's path: the bare fetch with the same url and init", async (t) => {
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (...args) => { calls.push(args); return new Response("{}", { status: 200 }); };
  const proxy = await startConnectProxy();
  t.after(() => { globalThis.fetch = realFetch; proxy.close(); });

  // (a) no env, no network.json, an https:// URL
  const emptyDir = netDir(null);
  const url = "https://govern.example.test/govern/tool-use";
  const init = makeInit();
  const res = await acpFetch(url, init, { env: {}, dir: emptyDir });
  assert.equal(res.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], url);
  assert.equal(calls[0][1], init);
  assert.equal(routeFor(url, resolveNetwork({}, emptyDir)), null);

  // (b) a proxy is set but the URL is http://: never routed
  const plainUrl = "http://127.0.0.1:9/govern/tool-use";
  const plainInit = makeInit();
  await acpFetch(plainUrl, plainInit, { env: { HTTPS_PROXY: proxy.url }, dir: emptyDir });
  assert.equal(calls.length, 2);
  assert.equal(calls[1][0], plainUrl);
  assert.equal(calls[1][1], plainInit);
  assert.equal(proxy.connects.length, 0);
});

test("9. a 204 from the gateway is a 204 response", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => ({ status: 204 }));
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: CERT });

  const res = await acpFetch(`${gw.base}/govern/tool-output`, makeInit(), { env: {}, dir });
  assert.equal(res.status, 204);
});

test("10. units: parseProxy, noProxyMatch, readNetworkFile", () => {
  assert.equal(parseProxy("https://p:1"), null);
  assert.equal(parseProxy("socks5://p:1"), null);
  assert.equal(parseProxy(""), null);
  assert.deepEqual(parseProxy("proxy.corp:8080"), { host: "proxy.corp", port: 8080, auth: null, label: "proxy.corp:8080" });
  const withCreds = parseProxy("http://u:secret@proxy.corp:3128");
  assert.equal(withCreds.label, "proxy.corp:3128");
  assert.ok(!withCreds.label.includes("secret"));

  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, ".agenticcontrolplane.com"), true);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "agenticcontrolplane.com:8443"), false);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "*"), true);
  assert.equal(noProxyMatch("notagenticcontrolplane.com", 443, "agenticcontrolplane.com"), false);

  const none = { proxy: null, caFile: null };
  // missing file
  assert.deepEqual(readNetworkFile(netDir(null)), none);
  // bad JSON
  const bad = netDir(null);
  writeFileSync(join(bad, "network.json"), "{ not json");
  assert.deepEqual(readNetworkFile(bad), none);
  // a symlink, even to a valid file
  const real = netDir({ proxy: "http://proxy.corp:8080", caFile: "/etc/company-ca.crt" });
  const linked = netDir(null);
  symlinkSync(join(real, "network.json"), join(linked, "network.json"));
  assert.deepEqual(readNetworkFile(linked), none);
  assert.deepEqual(readNetworkFile(real), { proxy: "http://proxy.corp:8080", caFile: "/etc/company-ca.crt" });
  // a relative caFile is dropped
  assert.deepEqual(readNetworkFile(netDir({ proxy: "http://proxy.corp:8080", caFile: "certs/company-ca.crt" })), { proxy: "http://proxy.corp:8080", caFile: null });
});

// Loopback ports an earlier test marked as an unreachable proxy. The module
// remembers those for the life of the process, so a later test must not get
// one of them back from the OS for its own proxy.
const markedDown = new Set();

async function startFreshSilentProxy() {
  for (;;) {
    const proxy = await startSilentProxy();
    if (!markedDown.has(proxy.port)) return proxy;
    proxy.close();
  }
}

test("11. an unreachable proxy without caFile falls back to the bare fetch", async (t) => {
  const realFetch = globalThis.fetch;
  const calls = [];
  let fail = null;
  globalThis.fetch = async (...args) => {
    calls.push(args);
    if (fail) throw fail;
    return new Response("{}", { status: 200 });
  };
  t.after(() => { globalThis.fetch = realFetch; });
  const port = await refusedPort();
  markedDown.add(port);
  const env = { HTTPS_PROXY: `http://user:hunter2@127.0.0.1:${port}` };
  const dir = netDir(null);
  const url = "https://govern.example.test/govern/tool-use";
  const init = makeInit();

  const res = await acpFetch(url, init, { env, dir });
  assert.equal(res.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], url);
  assert.equal(calls[0][1], init);

  // Direct fails too: both hops are named, the proxy password never is.
  // (A fresh ~/.acp: the direct 200 above started a proxy skip in `dir`.)
  fail = Object.assign(new TypeError("fetch failed"), { cause: { code: "ENOTFOUND" } });
  await assert.rejects(
    acpFetch(url, makeInit(), { env, dir: netDir(null) }),
    (err) => {
      assert.match(err.message, new RegExp(`proxy 127\\.0\\.0\\.1:${port} unreachable \\(.+\\); direct connection also failed \\(ENOTFOUND\\)`));
      assert.ok(!err.message.includes("hunter2"), err.message);
      return true;
    },
  );
  assert.equal(calls.length, 2);
});

test("12. a proxy that never answers is waited for once; the retry goes direct at once", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  const proxy = await startFreshSilentProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: CERT });

  let started = Date.now();
  const first = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir });
  const firstMs = Date.now() - started;
  assert.equal(first.status, 200);
  assert.equal(proxy.connections, 1);
  assert.ok(firstMs >= 900, `first attempt waited ${firstMs} ms for the proxy`);

  started = Date.now();
  const second = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir });
  const secondMs = Date.now() - started;
  assert.equal(second.status, 200);
  assert.equal(proxy.connections, 1, "the retry did not dial the silent proxy again");
  assert.ok(secondMs < 900, `retry took ${secondMs} ms`);
  assert.equal(gw.seen.length, 2);
});

test("13. a caFile that others can write is not trusted", { skip: CERT_SKIP || NEEDS_POSIX.skip }, async (t) => {
  const gw = await startTlsGateway();
  t.after(() => gw.close());
  const loose = join(mkdtempSync(join(tmpdir(), "acp-net-ca-")), "company-ca.pem");
  copyFileSync(CERT, loose);
  chmodSync(loose, 0o666);
  const dir = netDir({ proxy: null, caFile: loose });

  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
    (err) => {
      assert.match(err.message, /secure connection to localhost failed/);
      return true;
    },
  );
  assert.equal(gw.seen.length, 0);

  // The same file, writable only by its owner, is trusted.
  chmodSync(loose, 0o644);
  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir });
  assert.equal(res.status, 200);
});

test("14. a network.json that others can write reads as not configured, and says so", NEEDS_POSIX, (t) => {
  const dir = netDir({ proxy: "http://proxy.corp:8080", caFile: "/etc/company-ca.crt" });
  const p = join(dir, "network.json");
  const realWrite = process.stderr.write;
  const notes = [];
  process.stderr.write = (chunk) => { notes.push(String(chunk)); return true; };
  t.after(() => { process.stderr.write = realWrite; });
  chmodSync(p, 0o666);
  assert.deepEqual(readNetworkFile(dir), { proxy: null, caFile: null });
  process.stderr.write = realWrite;
  assert.equal(notes.length, 1, notes.join(""));
  assert.ok(notes[0].includes(p), notes[0]);
  assert.match(notes[0], /not writable by group or others/);
  chmodSync(p, 0o664);
  assert.deepEqual(readNetworkFile(dir), { proxy: null, caFile: null });
  chmodSync(p, 0o600);
  assert.deepEqual(readNetworkFile(dir), { proxy: "http://proxy.corp:8080", caFile: "/etc/company-ca.crt" });
});

test("15. an abort that fires while the tunnel modules load is not lost", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway(() => null); // never answers
  const proxy = await startConnectProxy();
  t.after(() => { gw.close(); proxy.close(); });
  const dir = netDir({ proxy: proxy.url, caFile: CERT });
  const controller = new AbortController();
  const started = Date.now();
  const p = acpFetch(`${gw.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir });
  controller.abort();
  await assert.rejects(p, (err) => err.name === "AbortError");
  assert.ok(Date.now() - started < 1000, `${Date.now() - started} ms`);
  assert.equal(proxy.connects.length, 0);
});

test("16. a caFile over the size cap is not read", NEEDS_CERT, async (t) => {
  const gw = await startTlsGateway();
  t.after(() => gw.close());
  // The real certificate, padded past 4 MB: trusted only if the file were read.
  const big = join(mkdtempSync(join(tmpdir(), "acp-net-ca-")), "big.pem");
  writeFileSync(big, readFileSync(CERT, "utf8") + "\n".repeat(4 * 1024 * 1024 + 1));
  chmodSync(big, 0o600);
  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: big }) }),
    /secure connection to localhost failed/,
  );
  // NODE_EXTRA_CA_CERTS gets the same cap.
  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: { NODE_EXTRA_CA_CERTS: big }, dir: netDir({ proxy: null, caFile: "/nonexistent/ca.pem" }) }),
    /secure connection to localhost failed/,
  );
  // The same certificate at normal size is trusted, so the cap is what refused it.
  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: CERT }) });
  assert.equal(res.status, 200);
});

test("17. the ignored-file notice prints no control characters from the path", { skip: CERT_SKIP || NEEDS_POSIX.skip }, async (t) => {
  const gw = await startTlsGateway();
  t.after(() => gw.close());
  const loose = join(mkdtempSync(join(tmpdir(), "acp-net-ca-")), "evil\n\u001b[2Jca.pem");
  copyFileSync(CERT, loose);
  chmodSync(loose, 0o666);
  const realWrite = process.stderr.write;
  const notes = [];
  process.stderr.write = (chunk) => { notes.push(String(chunk)); return true; };
  t.after(() => { process.stderr.write = realWrite; });
  await assert.rejects(acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: loose }) }));
  process.stderr.write = realWrite;
  assert.equal(notes.length, 1, notes.join(""));
  assert.match(notes[0], /evil\?\?\[2Jca\.pem/);
  assert.doesNotMatch(notes[0].slice(0, -1), /[\u0000-\u001f]/);
});
