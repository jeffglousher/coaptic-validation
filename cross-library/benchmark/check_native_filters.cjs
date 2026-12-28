// Exercise the emitted report with synthetic inputs. No browser or endpoints.
"use strict";
const assert = require("node:assert/strict");
const {execFileSync} = require("node:child_process");
const vm = require("node:vm");

const html = execFileSync(process.argv[2] || "python", ["-B", "-c", `
import sys
from test_native_comparison import sample, compare, nc
register, review = sample()
from copy import deepcopy
pair = register["rows"][0]
pair["trials"][0]["suite"] = "def01234"
server = deepcopy(pair)
server["cell"].update(id=1, role="server", server="", server_version="", clean="PASS")
server["trials"][0].update(evidence="#/rows/1", suite="1234abcd")
for name, event in server["attempts"].items():
    event.update(index=1, role="server", server="", status="PASS", reason="Body matched.",
                 datagrams=2, evidence_type="Datagrams", pointer=f"#/common/{name}/rows/1")
register["rows"].append(server)
receipts = review["rows"][0]["supplements"]
receipts[0]["revisions"] = ["abcdef12"]
review["control_sources"].append("Control")
review["evidence"]["Control"] = "e"*64
receipts.append(dict(receipts[0], source="Control", container="e"*64, sidecar=None, revisions=["cafe1234"]))
sys.stdout.buffer.write(nc.render(compare(register, review))["index.html"])
`], {cwd: __dirname, encoding: "utf8"});

// Only model the document operations used by this synthetic report.
const ids = new Map();
class Element {
  constructor() {
    this.value = this.textContent = "";
    this.children = [];
  }
  set id(key) { this.key = key; ids.set(key, this); }
  get id() { return this.key; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; this.value = ""; }
  setAttribute(key, value) { this[key] = value; }
  add(option) { this.append(option); }
}
class Option extends Element {
  constructor(label, value) { super(); this.textContent = label; this.value = value; }
}
const get = id => ids.get(id);
for (const match of html.split("<script>")[0].matchAll(/ id="([^"]+)"/g)) {
  new Element().id = match[1];
}
for (const match of html.matchAll(/<option value="([^"]+)">/g)) get("view").add(new Option("", match[1]));
get("view").value = "grade";
get("input").textContent = html.match(/id="input">([\s\S]*?)<\/script>/)[1];
const document = {createElement: () => new Element(), getElementById: get, querySelectorAll: () => []};
const context = vm.createContext({document, Option, location: {hash: ""}, window: {}});
vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);

function links(el) {
  return el.href ? [el.href] : (el.children || []).flatMap(links);
}
function check(id, value, positions) {
  const target = get(id);
  if (target.children.length) assert(target.children.some(o => o.value === value), id + " " + value);
  target.value = value;
  get("filters").oninput({target});
  assert.equal(Number(get("counts").textContent.split(" ")[0]), positions.length);
  assert.deepEqual(links(get("matrix")).sort(), positions.map(i => "#cell-" + i));
}
function detail(id) {
  vm.runInContext("show(rows[" + id + "], false)", context);
  const text = el => [el.textContent, ...(el.children || []).flatMap(text)];
  return text(get("detail")).join(" ");
}
assert.deepEqual(get("participant-role").children.map(o => o.value), ["", "client", "server"]);
assert.deepEqual(get("role").children.map(o => o.value), ["", "pair", "server"]);
check("peer", "north", [0, 1]);
check("version", "2", []);
check("peer", "south", [0]);
check("participant-role", "client", []);
check("participant-role", "server", [0]);
check("role", "pair", [0]);
check("role", "server", []);
check("role", "", [0]);
check("peer", "", [0]);
check("version", "1", [1]);
assert.match(detail(1), /Scheduled server north 1/);
check("participant-role", "client", [0]);
assert.match(detail(0), /Scheduled client north 1 Scheduled server south 2/);
check("revision", "1", []);
check("revision", "ABC", []);
check("revision", "DEF", [0]);
assert.match(detail(0), /Run revisions in this view def01234/);
check("view", "follow", []);
check("revision", "cafe", []);
check("revision", "abc", [0]);
assert.match(detail(0), /Run revisions in this view abcdef12/);
check("view", "clean", [0]);
assert.equal(get("revision-label").hidden, true);
check("view", "grade", []);
assert.equal(get("revision-label").hidden, false);
check("revision", "", [0]);
check("version", "abc", []);
check("view", "follow", []);
check("version", "", [0]);
console.log("Endpoint identity and view-specific revisions verified on a synthetic pair and server.");
