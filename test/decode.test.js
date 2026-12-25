import test from "node:test";
import assert from "node:assert/strict";
import { decodeStaticStrings } from "../src/decode.js";
import { decodeStaticStrings as publicDecodeStaticStrings } from "../src/index.js";

test("decodes printable Base64 literals as static text", () => {
  const result = decodeStaticStrings(
    "const payload = 'SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ==';",
  );
  assert.deepEqual(
    result.decodedStrings.map(({ decoded }) => decoded),
    ["Hello from static data"],
  );
  assert.deepEqual(result.diagnostics, []);
});

test("decodes short valid Base64 without diagnosing ordinary words", () => {
  const result = decodeStaticStrings("const short = 'SGVsbG8='; const word = 'ordinarywords';");
  assert.deepEqual(result.decodedStrings.map(({ decoded }) => decoded), ["Hello"]);
  assert.deepEqual(result.diagnostics, []);
});

test("skips invalid and oversized Base64 candidates with diagnostics", () => {
  const oversized = Buffer.alloc(256 * 1024 + 1, 65).toString("base64");
  const result = decodeStaticStrings(
    `const bad = 'SGVsbG8gV29ybGQ==='; const huge = '${oversized}';`,
  );
  assert.deepEqual(result.decodedStrings, []);
  assert.ok(
    result.diagnostics.some((message) => message.includes("invalid Base64")),
  );
  assert.ok(result.diagnostics.some((message) => message.includes("256 KiB")));
});

test("caps aggregate decoded output at 1 MiB", () => {
  const encoded = Buffer.alloc(200 * 1024, 65).toString("base64");
  const source = Array.from(
    { length: 6 },
    (_, i) => `const s${i} = '${encoded}';`,
  ).join("\n");
  const originalFrom = Buffer.from;
  let base64DecodeCalls = 0;
  Buffer.from = function (...args) {
    if (args[1] === "base64") base64DecodeCalls += 1;
    return originalFrom.apply(this, args);
  };
  let result;
  try {
    result = decodeStaticStrings(source);
  } finally {
    Buffer.from = originalFrom;
  }
  assert.ok(
    result.decodedStrings.reduce(
      (sum, item) => sum + Buffer.byteLength(item.decoded),
      0,
    ) <=
      1024 * 1024,
  );
  assert.ok(result.diagnostics.some((message) => message.includes("1 MiB")));
  assert.equal(base64DecodeCalls, 5);
});

test("rejects oversized Base64 before decoding it", () => {
  const oversized = Buffer.alloc(256 * 1024 + 1, 65).toString("base64");
  const source = `const huge = '${oversized}';`;
  const originalFrom = Buffer.from;
  let base64DecodeCalls = 0;
  Buffer.from = function (...args) {
    if (args[1] === "base64") base64DecodeCalls += 1;
    return originalFrom.apply(this, args);
  };
  try {
    const result = decodeStaticStrings(source);
    assert.deepEqual(result.decodedStrings, []);
    assert.ok(
      result.diagnostics.some((message) => message.includes("256 KiB")),
    );
    assert.equal(base64DecodeCalls, 0);
  } finally {
    Buffer.from = originalFrom;
  }
});

test("public decode rejects source above the default 2 MiB limit", () => {
  assert.throws(
    () => publicDecodeStaticStrings("x".repeat(2 * 1024 * 1024 + 1)),
    /2 MiB/,
  );
});


test('groups repeated invalid literal diagnostics without hiding other limits', () => {
  const source = Array(40).fill('"Abcd12345"').join(';') + ';"' + 'Q'.repeat(400000) + '"';
  const { diagnostics } = decodeStaticStrings(source);
  assert.ok(diagnostics.some(message => message.includes('40 similar literals')));
  assert.ok(diagnostics.some(message => message.includes('256 KiB')));
});
