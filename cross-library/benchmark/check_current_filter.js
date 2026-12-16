// Node smoke test against an actual private export, using the shipped predicate.
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const html = fs.readFileSync(path.join(process.argv[2], "index.html"), "utf8");
const script = fs.readFileSync(path.join(__dirname, "current_filter.js"), "utf8").replaceAll("\r\n","\n");
assert.ok(html.includes("<script>" + script + "</script>"));
const matches = vm.runInNewContext(script + "\nmatchesTrial", {});
const rows = Array.from(html.matchAll(/<tr (data-campaign=.*?)>/g), ([_, text]) =>
    Object.fromEntries(Array.from(text.matchAll(/data-([a-z]+)="([^"]*)"/g), ([_, k, v]) => [k, v])));
function count(fields) { return rows.filter(r => matches(r, fields)).length; }
assert.equal(count({campaign:"Block2 receiver", role:"server", verdict:"PASS"}), 5);
assert.equal(count({campaign:"Block2 receiver", role:"client"}), 0);
const clean = {campaign:"Clean rebuild"};
assert.equal(count(clean), 370);
assert.equal(count({...clean, role:"pair"}), 200);
assert.equal(count({...clean, role:"pair", verdict:"PASS"}), 112);
assert.equal(count({...clean, role:"pair", verdict:"FAIL"}), 8);
assert.equal(count({...clean, stimulus:"not reached"}), 5);
assert.equal(count({...clean, revision:"afbfb11f37e96f25e1073922bf5852e54d80cebd"}), 370);
assert.equal(count({...clean, implementation:"coaptic", verdict:"FAIL", role:"client"}), 0);
assert.equal(count({...clean, implementation:"go-coap", verdict:"FAIL", role:"client"}), 10);
const fail = {campaign: "Five stacks", implementation: "coaptic", verdict: "FAIL"};
assert.equal(count(fail), 2);
assert.equal(count({...fail, role:"client"}), 0);
assert.equal(count({...fail, role:"server"}), 2);
assert.equal(count({campaign:"Five stacks", stimulus:"not reached"}), 5);
assert.equal(count({campaign:"Historical", stimulus:"injected"}), 60);
assert.equal(count({campaign:"Atomic uploads", case:"P-REQUEST-TAG"}), 10);
assert.equal(count({revision:"a3fbaf5efed83f683f9b5eae167b95a9249fbbf7"}), 40);
assert.equal(count({revision:"489c6e1a4faa947cdc32645e8c451800cd6833bf"}), 12);
assert.equal(count({campaign:"Measurements", verdict:"UNRANKED"}), 40);
assert.equal(count({campaign:"Measurements", verdict:"PASS"}), 0);
console.log("Verified reviewed predicates on", rows.length, "observations");
