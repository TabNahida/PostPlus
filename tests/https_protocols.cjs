"use strict";
// Independent client for the two local listeners created by mail_clients_integration.py.
const assert = require("node:assert/strict");
const http2 = require("node:http2");
const https = require("node:https");
const { once } = require("node:events");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const tls = {
  ca: readFileSync(join(__dirname, "fixtures/localhost-test-only.crt")),
  servername: "localhost",
  family: 4
};

function request(session, path, data, headers = {}) {
  const stream = session.request({ ":path": path, ":method": data ? "POST" : "GET", ...headers });
  const result = once(stream, "response");
  stream.end(data);
  return result.then(async ([head]) => {
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    return { status: head[":status"], headers: head, body: Buffer.concat(chunks).toString("utf8") };
  });
}

async function check(port, admin, credentials) {
  const origin = "https://localhost:" + port;
  const session = http2.connect(origin, tls);
  session.setTimeout(10000, () => session.destroy(new Error("HTTP/2 timeout")));
  try {
    await once(session, "connect");
    assert.equal(session.alpnProtocol, "h2");
    const [health, home, image] = await Promise.all(["/health", "/", "/airmail.svg"].map(path => request(session, path)));
    assert.equal(health.status, 200);
    assert.equal(home.status, 200);
    assert.match(home.body, admin ? /admin[.]js/ : /app[.]js/);
    assert.equal(image.status, 200);
    assert.match(image.body, /<svg/);
    assert.ok(image.body.length > 65536);
    assert.equal(home.headers.connection, undefined);
    assert.equal(home.headers["x-content-type-options"], "nosniff");
    assert.equal((await request(session, "/api/login", "x".repeat(16385))).status, 413);
    if (!admin) {
      assert.equal((await request(session, "/api/send", "{}")).status, 401);
      const login = await request(session, "/api/login", credentials, { "content-type": "application/json" });
      assert.equal(login.status, 200, login.body);
      const cookie = login.headers["set-cookie"][0].split(";")[0];
      assert.equal((await request(session, "/api/session", null, { cookie })).status, 200);
      assert.equal((await request(session, "/api/send", "{}", { cookie })).status, 403);
    }
  } finally {
    session.destroy();
  }
  const call = https.get(origin + "/health", { ...tls, agent: false, ALPNProtocols: ["http/1.1"], timeout: 10000 });
  call.on("timeout", () => call.destroy(new Error("HTTP/1.1 timeout")));
  const [response] = await once(call, "response");
  assert.equal(response.socket.alpnProtocol, "http/1.1");
  assert.equal(response.statusCode, 200);
  response.resume();
  await once(response, "end");
}

(async () => {
  const credentials = readFileSync(0, "utf8");
  await check(process.argv[2], false, credentials);
  await check(process.argv[3], true, credentials);
  console.log("PASS HTTPS ALPN h2, concurrent streams, login, CSRF, body limits and HTTP/1.1 fallback on local portals");
})().catch(error => { console.error(error); process.exitCode = 1; });
