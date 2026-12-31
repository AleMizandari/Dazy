import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { actionBadge, conditionText, expressionOf, FIELDS, folded, isCopyable, OPERATORS, parseExpression, problemOf, short, valuesOf } from "../src/lib/expression.ts";

const KINDS = { string: "bytes", named: "text_map", int: "int", bool: "boolean", ip: "ip", list: "text_list" };

test("the builder offers every field the proxy has", () => {
  const source = readFileSync(new URL("../../crates/rules/src/fields.rs", import.meta.url), "utf8");
  const proxy = [...source.matchAll(/FieldDef \{ name: "([^"]+)", doc: "(?:[^"\\]|\\.)*", ty: (\w+)/g)].map((m) => `${m[1]} ${m[2]}`);
  assert.ok(proxy.length > 40);
  assert.deepEqual(FIELDS.map((f) => `${f.name} ${KINDS[f.kind]}`).sort(), proxy.sort());
});

const VALUES = { string: 'a "b" \\d{2} (c) and } d', named: "x, y", int: "30", bool: "", ip: "10.0.0.0/8\n2001:db8::1", list: "SQL Injection" };

test("every condition the builder makes, it reads back", () => {
  for (const { name: field, kind } of FIELDS) {
    for (const { op } of OPERATORS[kind]) {
      const c = { field, op, value: VALUES[kind], ...(kind === "named" ? { name: "X-Token" } : {}) };
      const text = conditionText(c);
      const back = parseExpression(text);
      assert.equal(back?.items.length, 1, text);
      assert.equal(back.items[0].op, op, text);
      assert.equal(conditionText(back.items[0]), text);
    }
  }
});

test("conditions in the rule language", () => {
  const of = (field, op, value, name) => conditionText({ field, op, value, name });
  assert.equal(of("ip.src.country", "not_in", "de, nl"), 'not ip.src.country in {"DE" "NL"}');
  assert.equal(of("http.request.headers", "eq", 'say "hi"', "X-Token"), 'any(http.request.headers["x-token"][*] eq "say \\"hi\\"")');
  assert.equal(of("http.request.cookies", "ne", "1", "Seen"), 'not any(http.request.cookies["Seen"][*] eq "1")');
  assert.equal(of("http.request.headers", "not_exists", "", "x-a"), 'not any(http.request.headers["x-a"][*] ge "")');
  assert.equal(of("http.request.uri.path", "not_starts_with", "/a"), 'not starts_with(http.request.uri.path, "/a")');
  assert.equal(of("http.user_agent", "in", "Mozilla/5.0 (X11, Linux)\ncurl/8.0\n\ncurl/8.0"), 'http.user_agent in {"Mozilla/5.0 (X11, Linux)" "curl/8.0"}');
});

test("groups are read back", () => {
  const a = { field: "tls.ja4", op: "eq", value: "x" };
  const b = { field: "ssl", op: "is", value: "" };
  const text = expressionOf({ join: "and", items: [a, { join: "or", conditions: [a, b] }] });
  assert.equal(text, 'tls.ja4 eq "x" and (tls.ja4 eq "x" or ssl)');
  const back = parseExpression(text);
  assert.deepEqual([back.join, back.items[1].join, back.items[1].conditions.length], ["and", "or", 2]);
  assert.equal(expressionOf(back), text);
  assert.equal(expressionOf({ join: "and", items: [a, { join: "or", conditions: [b] }] }), 'tls.ja4 eq "x" and ssl');
});

test("what was written by hand opens where it can", () => {
  assert.deepEqual(parseExpression(""), { join: "and", items: [] });
  assert.deepEqual(parseExpression("ip.src eq 192.0.2.1").items, [{ field: "ip.src", op: "in", value: "192.0.2.1" }]);
  assert.equal(parseExpression('http.request.headers["x-a"][0] eq "b"').items[0].name, "x-a");
  for (const other of [
    'http.host eq "a" and bot.score lt 3 or ssl',
    'ssl and (ssl or (ssl and ssl))',
    'lower(http.host) eq "a"',
    'http.host eq "a',
    'http.user_agent eq "\\x41"',
    'nothing eq "a"',
    "not bot.score lt 3",
    "ssl and",
    "bot.score eq \"3\"",
  ])
    assert.equal(parseExpression(other), null, other);
});

test("a condition says what is wrong with it", () => {
  const of = (field, op, value, name) => problemOf({ field, op, value, name });
  assert.match(of("http.host", "eq", " "), /give a value/);
  assert.match(of("http.request.headers", "exists", "", ""), /give its name/);
  assert.equal(of("http.request.headers", "exists", "", "x-a"), "");
  assert.equal(of("ip.src", "in", "10.0.0.0/8, 192.0.2.1 2001:db8::/32 10.0.0.1..10.0.0.9"), "");
  for (const bad of ["10.0.0.256", "10.0.0.0/33", "example.com", "1.2.3", "2001:db8::/129", ":::1"]) assert.match(of("ip.src", "in", `10.0.0.1\n${bad}`), /not an address/, bad);
  assert.match(of("bot.score", "lt", "low"), /not a number/);
  assert.equal(of("ip.src.asnum", "in", "64500 64510..64520"), "");
});

test("many thousand values", () => {
  const value = Array.from({ length: 50_000 }, (_, i) => `10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`).join("\n");
  const c = { field: "ip.src", op: "in", value };
  assert.equal(problemOf(c), "");
  const text = `${conditionText(c)} and ssl`;
  assert.equal(valuesOf(parseExpression(text).items[0]).length, 50_000);
  assert.equal(short(text), "ip.src in {50,000 values} and ssl");
  const agents = conditionText({ field: "http.user_agent", op: "in", value: value.replace(/^/gm, "app } ") });
  assert.equal(folded(agents), "http.user_agent in {50,000 values}");
});

test("lists show expressions short", () => {
  assert.equal(short('starts_with(http.request.uri.path, "/v1/") and ip.src.country ne "DE"'), 'path starts_with "/v1/" and country ne "DE"');
  assert.equal(short('any(http.request.headers["x-a"][*] eq "b") or not any(http.request.cookies["c"][*] ge "")'), 'header x-a eq "b" or not cookie c exists');
  assert.equal(folded('http.host matches "a{2} b c d e" and bot.score in {1 2}'), 'http.host matches "a{2} b c d e" and bot.score in {1 2}');
});

test("an Allow rule says what it skips", () => {
  assert.equal(actionBadge({ action: "allow" }).label, "Allow");
  assert.equal(actionBadge({ action: "allow", params: { skip: ["shield", "rules", "inspection"] } }).label, "Allow · skips all");
  assert.equal(actionBadge({ action: "allow", params: { skip: ["shield"] } }).label, "Allow · skips DDoS limits");
});

test("a rule on a fingerprint alone can be copied", () => {
  assert.ok(isCopyable('tls.ja4 eq "x"'));
  assert.ok(!isCopyable('tls.ja4 eq "x" and any(http.request.headers["x-key"][*] eq "s")'));
  assert.ok(!isCopyable('http.request.uri.path eq "/hook"'));
  assert.ok(isCopyable('tls.ja4 eq "x" and (any(http.request.headers["x-key"][*] eq "s") or starts_with(http.user_agent, "App/"))'));
  assert.ok(isCopyable('tls.ja4 eq "x" and not ip.src in {192.0.2.1}'));
  assert.ok(!isCopyable('tls.ja4 eq "x" and (ip.src in {192.0.2.1} or any(http.request.cookies["k"][*] eq "s"))'));
});
