import { test } from "node:test";
import assert from "node:assert/strict";
import { conditionText, expressionOf, parseExpression, short } from "../src/lib/expression.ts";

test("what the builder makes, it reads back", () => {
  const conditions = [
    { field: "http.request.uri.path", op: "wildcard", value: "/admin*" },
    { field: "ip.src.country", op: "not_in", value: "DE, NL" },
    { field: "bot.score", op: "lt", value: "30" },
    { field: "http.request.headers", op: "eq", value: 'say "hi"', name: "X-Token" },
    { field: "ip.src", op: "in", value: "10.0.0.0/8 192.0.2.1" },
    { field: "bot.verified", op: "not", value: "" },
    { field: "waf.attack_types", op: "has", value: "SQL Injection" },
    { field: "http.request.uri.path", op: "starts_with", value: "/a and b" },
  ];
  for (const join of ["and", "or"]) {
    const text = expressionOf(conditions, join);
    const back = parseExpression(text);
    assert.ok(back, text);
    assert.equal(back.join, join);
    assert.deepEqual(back.conditions.map(conditionText), conditions.map(conditionText));
  }
  assert.equal(conditionText(conditions[1]), 'not ip.src.country in {"DE" "NL"}');
  assert.equal(conditionText(conditions[3]), 'http.request.headers["x-token"][0] eq "say \\"hi\\""');
});

test("anything else is left as text", () => {
  assert.equal(parseExpression('a eq "1" and (b eq "2" or c eq "3")'), null);
  assert.equal(parseExpression('http.host eq "a" and bot.score lt 3 or ssl'), null);
  assert.equal(parseExpression("lower(http.host) eq \"a\""), null);
  assert.deepEqual(parseExpression(""), { conditions: [], join: "and" });
});

test("lists show expressions short", () => {
  assert.equal(short('starts_with(http.request.uri.path, "/v1/") and ip.src.country ne "DE"'), 'path starts_with "/v1/" and country ne "DE"');
});
