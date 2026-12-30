import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeFirewallDiff,
  filterEvents,
  hasPrototypePollutionKey
} from "../src/engine.mjs";
import handler from "../api/index.mjs";

function createMockRes() {
  const headers = {};
  let body = "";
  return {
    statusCode: 200,
    headers,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    end(chunk = "") { body += chunk; },
    get json() { return JSON.parse(body); }
  };
}

test("filterEvents returns all 4 vendors by default and filters by Palo Alto", () => {
  const all = filterEvents("ALL");
  assert.equal(all.items.length, 4);

  const pan = filterEvents("Palo Alto");
  assert.equal(pan.items.length, 1);
  assert.equal(pan.items[0].vendor, "Palo Alto");
});

test("analyzeFirewallDiff flags over-permissive any/any rules and removed Telnet blocks", () => {
  const pre = "rule block-legacy-telnet { from any; to any; port 23; action deny; }";
  const post = "rule temp-debug { from any; to retail-pos; port any; action allow; }";
  const report = analyzeFirewallDiff(pre, post);
  assert.equal(report.verdict, "ROLLBACK_ADVISED");
  assert.equal(report.riskCount, 2);
});

test("analyzeFirewallDiff approves clean change window with zero policy drift", () => {
  const pre = "rule block-legacy-telnet { from any; to any; port 23; action deny; }";
  const post = `${pre}\nrule allow-splunk-hec { from sec-net; to splunk-core; port 8088; action allow; }`;
  const report = analyzeFirewallDiff(pre, post);
  assert.equal(report.verdict, "APPROVED");
  assert.equal(report.riskCount, 0);
});

test("hasPrototypePollutionKey rejects __proto__ payloads", () => {
  const malicious = JSON.parse('{"preConfig":"a","postConfig":"b","__proto__":{"x":1}}');
  assert.equal(hasPrototypePollutionKey(malicious), true);
  assert.equal(hasPrototypePollutionKey({ preConfig: "a", postConfig: "b" }), false);
});

test("API handler enforces security headers and blocks prototype pollution", async () => {
  const res = createMockRes();
  const malicious = JSON.parse('{"preConfig":"a","postConfig":"b","__proto__":{"x":1}}');
  await handler(
    { method: "POST", url: "/api/diff", headers: {}, body: malicious, socket: { remoteAddress: "127.0.0.1" } },
    res
  );
  assert.equal(res.statusCode, 400);
  assert.equal(res.headers["x-frame-options"], "DENY");
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  assert.ok(res.headers["strict-transport-security"]);
});
