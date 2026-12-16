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
