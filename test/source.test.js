import test from "node:test";
import assert from "node:assert/strict";
import { beautify, validateSource } from "../src/source.js";
import { beautify as publicBeautify } from "../src/index.js";
import { extractIndicators } from "../src/indicators.js";

test("validateSource enforces the default UTF-8 byte limit", () => {
  assert.equal(validateSource("const x = 1;").sourceBytes, 12);
  assert.throws(() => validateSource("x".repeat(2 * 1024 * 1024 + 1)), /2 MiB/);
});

test("validateSource supports an explicit byte limit", () => {
  assert.throws(
    () => validateSource("hello", { maxSourceBytes: 4 }),
    /4 bytes/,
  );
});

test("default source bound accepts exact multibyte bytes and rejects one byte over", () => {
  const exact = "é".repeat(1024 * 1024);
  assert.equal(validateSource(exact).sourceBytes, 2 * 1024 * 1024);
  assert.throws(() => validateSource(`${exact}x`), /2 MiB/);
});

test("extractIndicators finds URLs, WebSocket URLs, domains, and IPs", () => {
  assert.deepEqual(
    extractIndicators(
      "https://example.com/a ws://socket.example.net:8080 192.0.2.4",
    ),
    {
      urls: ["https://example.com/a", "ws://socket.example.net:8080"],
      websocketUrls: ["ws://socket.example.net:8080"],
      domains: ["example.com", "socket.example.net"],
      ipAddresses: ["192.0.2.4"],
    },
  );
});

test("beautify returns original malformed source instead of throwing", async () => {
  const malformed = "function { unclosed";
  assert.equal(await beautify(malformed), malformed);
});

test("public beautify rejects source above the default 2 MiB limit", async () => {
  await assert.rejects(
    publicBeautify("x".repeat(2 * 1024 * 1024 + 1)),
    /2 MiB/,
  );
});
