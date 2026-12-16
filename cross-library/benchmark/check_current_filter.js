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
const origin = {campaign:"Origin controls",role:"server"};
const texts = Array.from(html.matchAll(/<tr data-campaign=[^>]*>([\s\S]*?)<\/tr>/g),
    ([_, body]) => body.replace(/<[^>]*>/g,"").toLowerCase());
assert.equal(texts.length, rows.length);
for (let i=0; i<rows.length; i++) rows[i].search = texts[i];
assert.equal(count({...origin,search:"7252-2039-1"}),2);
assert.equal(count({...origin,search:"7959-525-1"}),1);
assert.equal(count(origin),120);
assert.equal(count({...origin,role:"client"}),0);
assert.equal(count({...origin,verdict:"PARTIAL"}),32);
assert.equal(count({...origin,verdict:"FAIL"}),18);
assert.equal(count({...origin,revision:"fbb7cf3ac0774fa660c15665bbe0ca5021c4debf"}),120);
assert.equal(count({...origin,case:"O-CRITICAL-NON",implementation:"coaptic",verdict:"FAIL"}),2);
assert.equal(count({...origin,case:"O-BLOCK-SEVEN",verdict:"FAIL"}),8);
for (const implementation of ["libcoap","go-coap","coap-rs","aiocoap","coaptic"]) {
    assert.equal(count({...origin,implementation}),24);
}
const location = {campaign:"Location responses", role:"client"};
assert.equal(count(location), 110);
assert.equal(count({...location, case:"P-LOCATION-RESERVED", verdict:"FAIL"}), 60);
assert.equal(count({...location, case:"P-LOCATION-ACCEPT", verdict:"PASS"}), 45);
assert.equal(count({...location, case:"P-OPTION-CRITICAL", verdict:"PASS"}), 2);
assert.equal(count({...location, implementation:"coaptic", verdict:"FAIL"}), 12);
assert.equal(count({...location, role:"server"}), 0);
const forms = {campaign:"Location ACK and NON",role:"client"};
assert.equal(count(forms), 220);
assert.equal(count({...forms, verdict:"PARTIAL"}), 3);
assert.equal(count({...forms, case:"P-LOCATION-ACCEPT", verdict:"PASS"}), 90);
for (const campaign of ["Fixed cadence","Shifted cadence"]) {
    const paced = {campaign, role:"server", case:"P-GET"};
    assert.equal(count(paced), 100);
    for (const [label, revision] of [
        ["Fixed cadence","bc8bbf8e9ce88be9a1f80589a4f630de95d9a180"],
        ["Shifted cadence","01eaf6f688dd1bdc28e268f85293c4a9223032c2"]]) {
        assert.equal(count({...paced, revision}), label === campaign ? 100 : 0);
        assert.ok(html.includes('value="' + revision + '"'));
    }
    assert.equal(count({...paced, verdict:"PASS"}), 0);
    assert.equal(count({...paced, role:"client"}), 0);
    for (const implementation of ["coaptic","libcoap","go-coap","coap-rs","aiocoap"]) {
        assert.equal(count({...paced, implementation}), 20);
        assert.equal(count({...paced, implementation, profile:"Windows UDP · 4 sockets"}), 10);
    }
}
assert.equal(count({campaign:"Fixed cadence", implementation:"go-coap", verdict:"PARTIAL"}), 2);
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
const terminal = {campaign:"Terminal PUT"};
assert.equal(rows.length,3234);
const checks = {campaign:"Adapter recheck"};
assert.equal(count(checks),80);
assert.equal(count({...checks,role:"pair"}),50);
assert.equal(count({...checks,verdict:"PASS"}),42);
assert.equal(count({...checks,verdict:"PARTIAL"}),28);
assert.equal(count({...checks,verdict:"DIAGNOSTIC"}),10);
assert.equal(count({...checks,profile:"Revised · Common server",search:"adapter · reported reset"}),8);
assert.equal(count({...checks,profile:"Original · Common server",search:"adapter · exit 101"}),8);
assert.equal(count({campaign:"Reset diagnostic",verdict:"DIAGNOSTIC"}),16);
assert.equal(count({campaign:"Reset diagnostic",search:"matching reset logged"}),5);
assert.ok(html.includes('href="#rfc7252-1183"') && html.includes('id="rfc7252-1183"'));
const lengths = {campaign:"Token boundaries"};
assert.equal(count({...lengths,role:"server"}),84);
assert.equal(count({...lengths,role:"server",implementation:"aiocoap",verdict:"FAIL"}),1);
assert.equal(count({...lengths,role:"client"}),10);
assert.equal(count({...lengths,verdict:"NOT IMPLEMENTED"}),4);
const tokens = {campaign:"Token directions"};
assert.equal(count(tokens),119);
assert.equal(count({...tokens,role:"pair"}),86);
assert.equal(count({...tokens,role:"pair",verdict:"PARTIAL"}),39);
assert.equal(count({...tokens,role:"pair",verdict:"PASS"}),35);
assert.equal(count({...tokens,role:"pair",verdict:"FAIL"}),12);
assert.equal(count({...tokens,search:"client exited 101"}),8);
assert.equal(count({...tokens,search:"first output at none"}),0);
assert.equal(count({...tokens,search:"no output observed"}),37);
assert.equal(count({...tokens,search:"fixed-body control injects"}),16);
assert.equal(count({...tokens,role:"pair",search:"observed /test token · 2 bytes"}),6);
assert.equal(count({...tokens,role:"pair",search:"get body · not reached"}),24);
assert.ok(html.includes("libcoap client to go-coap server") && html.includes("Of 112 combinations above eight bytes"));
assert.equal(count({...tokens,profile:"Single matching ACK"}),17);
assert.equal(count({...tokens,profile:"Wrong suffix then matching ACK"}),16);
assert.equal(count({...tokens,role:"pair",search:"withheld by relay"}),6);
assert.equal(count({...tokens,role:"pair",search:"application receipt verified separately"}),1);
assert.equal(count({...tokens,search:"7252-1956-1"}),119);
assert.equal(count({...tokens,revision:"b0890611c4669a74373c89ad6bb9522b33b9347d"}),119);
assert.ok(html.includes('href="#marker-7252-1956-1"') && html.includes('id="marker-7252-1956-1"'));
assert.equal(count(terminal),30);
assert.equal(count({...terminal,role:"pair"}),20);
assert.equal(count({...terminal,role:"server",implementation:"coap-rs",verdict:"FAIL"}),5);
assert.equal(count({...terminal,role:"client",implementation:"coap-rs",verdict:"FAIL"}),1);
assert.equal(count({...terminal,role:"pair",implementation:"coaptic"}),8);
assert.equal(count({...terminal,role:"pair",verdict:"PASS"}),15);
assert.equal(count({...terminal,search:"0 extra datagrams"}),30);
assert.equal(count({campaign:"Clean atomic"}),40);
assert.equal(count({campaign:"Clean atomic",case:"P-REQUEST-TAG",verdict:"FAIL"}),4);
assert.equal(count({campaign:"Clean atomic",implementation:"libcoap",search:"empty ack only"}),2);
assert.equal(count({campaign:"Clean atomic",revision:"d2ab6fb271bb3040c0f7a4d8a100c19a69607558"}),40);
assert.equal(count({revision:"a64a69f961c254dbbd846328ca10ab4f7f80622f"}),36);
const clients = {campaign:"Overlapping clients",case:"P-REQUEST-TAG"};
assert.equal(count({...clients, role:"client"}),6);
assert.equal(count({...clients, role:"server"}),0);
assert.equal(count({...clients, verdict:"PASS"}),4);
assert.equal(count({...clients, implementation:"go-coap", profile:"Default request limits", verdict:"PARTIAL"}),1);
assert.equal(count({...clients, implementation:"go-coap", profile:"Two parallel requests", verdict:"FAIL"}),1);
assert.equal(count({...clients, search:"7252-1862-1"}),5);
assert.equal(count({...clients,profile:"Default request limits",search:"ack obligation was untested"}),1);
assert.equal(count({...terminal,role:"pair",search:"result 68 73746f726564"}),20);
assert.equal(count({...terminal,role:"pair",search:"required receipt",verdict:"FAIL"}),5);
assert.equal(count({...terminal,role:"client",search:"first eight sha-256 bytes"}),5);
assert.ok(html.includes('href="#rfc9175-759"') && html.includes('id="rfc9175-759"'));
assert.equal(count({...clients, implementation:"coaptic", search:"refusal"}),1);
console.log("Verified reviewed predicates on", rows.length, "observations");
