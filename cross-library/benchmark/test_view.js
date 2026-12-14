// Minimal DOM contract for the offline readout. No server or browser needed.
const assert = require("node:assert/strict");
const {readFileSync} = require("node:fs");
const vm = require("node:vm");
const html = readFileSync(process.argv[2], "utf8");
const script = html.split("<script>")[1].split("</script>")[0];
const record = html.split('type="application/json">')[1].split("</script>")[0];
const data = JSON.parse(record);

function node(tag) {
  return {
    tag, style:{}, children: [], value: "", textContent: "",
    append(n) {
      if (n.tag === "option" && this.children.length === 0) this.value = n.textContent;
      this.children.push(n);
    },
    replaceChildren() {this.children = [];},
    setAttribute(k, v) {this[k] = v;},
    click() {this.onclick();},
    showModal() {this.open = true;},
    close() {this.open = false;}
  };
}
const ids = Object.fromEntries([...html.matchAll(/<(\w+) [^<>]*?\bid="(\w+)"/g)]
    .map(([, tag, id]) => [id, node(tag)]));
ids.record.textContent = record;
vm.runInNewContext(script, {
  document: {getElementById: id => ids[id], createElement: node}
}, {timeout: 5000});
const rows = () => Number(ids.count.textContent.split(" ")[0]);
const filter = q => {ids.query.value = q; ids.query.oninput();};
const all = n => [n, ...n.children.flatMap(all)];
assert.equal(ids.title.textContent,"Compare libraries");
assert.equal(rows(),546);
assert.equal(ids.sections.children.length,49);
ids.sections.value="0";ids.sections.onchange();
assert.equal(rows(), 370);
for (const item of ids.status.children) {
  ids.status.value = item.textContent;
  ids.status.onchange();
  assert.equal(rows(), data.rows.filter(r => r.scheduled &&
    (item.textContent === "All" || r.status === item.textContent)).length);
}
ids.status.value="All";ids.status.onchange();
function selectCost(label){
  ids.cost.value=label;ids.cost.onchange();
}
selectCost("With timing");
assert.ok(ids.note.textContent.includes("Discovery allows ignored unicast queries"));
assert.ok(ids.note.textContent.includes("Observe uses different cancellation modes"));
assert.ok(ids.note.textContent.includes("Five-server timing links"));
assert.equal(rows(),35);
assert.equal(all(ids.rows).filter(n=>n.tag==="summary").length,50);
assert.ok(ids.rows.children.every(row=>row.children[0].textContent.endsWith(" · server")));
assert.equal(ids.rows.children.length,7);
filter("P-BLOCK1");assert.equal(rows(),5);
assert.equal(all(ids.rows).filter(n=>n.tag==="summary"&&n.textContent.includes("FAIL atomic")).length,1);
assert.ok(all(ids.rows).some(n=>n.href==="block1-wait-reuse.json.gz"));
assert.equal(all(ids.rows).filter(n=>n.href==="block1-meta-field.json.gz").length,5);
assert.equal(all(ids.rows).filter(n=>n.tag==="summary"&&n.textContent.endsWith("FAIL timed")).length,3);
assert.equal(all(ids.rows).filter(n=>n.tag==="summary"&&n.textContent.endsWith("PASS timed")).length,2);
const c1 = ids.rows.children[0].children[1];
assert.ok(all(c1).some(n=>n.tag==="summary"&&n.textContent.includes("472b188")));
all(c1).find(n=>n.tag==="button").onclick();
assert.ok(all(ids.info).some(n=>n.tag==="summary"&&n.textContent.includes("RFC 7959 catalog")));
assert.ok(all(ids.info).some(n=>n.href==="block1-meta-field.json.gz"));
ids.close.onclick();
filter("P-GET");assert.equal(rows(),5);
assert.equal(all(ids.rows).filter(n=>n.tag==="summary").length,10);
assert.ok(all(ids.rows).some(n=>n.tag==="summary"&&n.textContent.includes("72ef786")));
filter("I-GET");assert.equal(rows(),0);
filter("");selectCost("No timing link");assert.equal(rows(),335);
assert.equal(all(ids.rows).filter(n=>n.tag==="summary").length,0);
filter("P-BLOCK1");assert.equal(rows(),5);
assert.equal(ids.rows.children[0].children[0].textContent,"P-BLOCK1 · client");
filter("");selectCost("All cases");assert.equal(rows(),370);
assert.equal(ids.nav.children.length, 49);
for (const tab of ids.nav.children) {
  tab.onclick();
  assert.equal(ids.title.textContent, tab.textContent);
  assert.equal(ids.sections.children[Number(ids.sections.value)].textContent,tab.textContent);
  assert.ok(rows() > 0, tab.textContent);
  if (tab.textContent === "Release" || tab.textContent === "Additional checks") {
    const buttons = all(ids.rows).filter(n => n.tag === "button");
    assert.equal(buttons.length, rows());
    if (tab.textContent==="Additional checks") {
      assert.equal(buttons.filter(b=>b.textContent==="PASS (filtered)").length,2);
      assert.equal(buttons.filter(b=>b.textContent==="PASS (ignored)").length,3);
    }
    let directLinks=0;
    for (const button of buttons) {
      button.onclick();
      assert.ok(ids.detail.open);
      const links = all(ids.info).filter(n => n.tag === "a");
      directLinks+=links.filter(n=>n.href.startsWith("rs-direct-")).length;
      assert.ok(links.some(n=>n.href.endsWith(".json")));
      assert.deepEqual(links.map(n=>n.href).filter(h=>!h.endsWith(".json")).sort(),
        ids.info.children[0].textContent==="P-BLOCK1 · server"?
         ["block1-meta-field.json.gz","block1-wait-reuse.json.gz"]:[]);
      ids.close.onclick();
      assert.ok(!ids.detail.open);
    }
    assert.equal(directLinks,tab.textContent==="Release"?14:0);
  }
  if(["Compare libraries","Release","Additional checks"].includes(tab.textContent)){
    for(const [mode,total] of [["ignored",15],["filtered",10]]){
      filter(" "+mode.toUpperCase()+" ");
      assert.equal(rows(),tab.textContent==="Release"?0:total);
      assert.ok(all(ids.rows).filter(v=>v.tag==="button").every(v=>v.textContent.endsWith("("+mode+")")));
    }
    filter("");
  }
  if(["Two clients","Shared GETs"].includes(tab.textContent)){
    const five=tab.textContent==="Shared GETs",m=five?data.five_native:data.two_clients;
    const full=m.windows.filter(w=>!w.interrupted),count=full.length;
    if(five){
      assert.ok(all(ids.note).some(n=>n.textContent.includes("4096 B · aiocoap · Inconclusive · interrupted attempt")));
      assert.ok(all(ids.note).some(n=>n.href==="NATIVE-PATH.md"));
      assert.ok(all(ids.note).some(n=>n.textContent.includes("57,600 verified GETs")));
      assert.ok(all(ids.note).some(n=>n.href==="NATIVE-RATE.md"));
      assert.ok(all(ids.note).some(n=>n.textContent.includes("115,200 verified GETs at 400/s")));
      assert.equal(all(ids.note).filter(n=>n.textContent.includes("CPU time inconclusive")).length,6);
      assert.ok(all(ids.note).some(n=>n.textContent.includes("+53,851 cycles/GET")));
      assert.ok(all(ids.note).some(n=>n.textContent.includes("+55,496 cycles/GET")));
      assert.equal(all(ids.rows).filter(n=>n.tag==="p"&&n.textContent.startsWith("Before timing · ")).length,full.length*2);
    }
    const missing=m.windows.length-count;
    assert.equal(rows(),count*2+missing);
    assert.equal(all(ids.note).filter(n=>n.textContent.includes("paired Δ µs/GET")).length,five?m.comparisons.flatMap(c=>Object.values(c.pairs)).filter(p=>p.rounds.length).length:2);
    const links=()=>all(ids.rows).filter(n=>n.href).map(n=>n.href);
    assert.equal(new Set(links()).size,m.windows.length);
    assert.ok(ids.intro.textContent.includes("fewer than 32 missed starts"));
    for(const side of ["left","right"]){
      filter(side);assert.equal(rows(),count);
      assert.deepEqual(links(),full.map(w=>w.evidence));
      full.forEach((w,i)=>{
        const r=w.clients[side],cost=w.costs[side],cells=ids.rows.children[i].children;
        const ms=v=>(v/1e6).toFixed(4);
        assert.deepEqual(cells.slice(0,14).map(c=>String(c.textContent)),[
          w.server,w.size,(w.turn+1)+" / "+(five?w.repeat+1:w.arm),side,r.timing?"PASS":"FAIL",w.timing?"PASS":"FAIL",
          r.completed,r.late,r.missed_starts,ms(r.scheduled_p99_ns),ms(r.service_p99_ns),ms(r.jitter_ns),
          cost.ticks<20?"Unresolved":(cost.cpu_ns/r.completed/1000).toFixed(2),cost.ticks
        ].map(String));
        const enough=Object.values(w.costs).every(s=>s.ticks>=20);
        assert.equal(cells[14].children[0].children[0].textContent,enough?"All CPU floors met":"Below CPU floor");
      });
    }
    filter("libcoap");assert.equal(rows(),32);
    filter("4096");assert.equal(rows(),m.windows.filter(w=>w.size===4096).reduce((n,w)=>n+(w.interrupted?1:2),0));
    filter("FAIL");assert.equal(rows(),full.filter(w=>!w.timing).length*2);
    filter("");
  }
  if(tab.textContent==="Compare libraries"){
    const panel=all(ids.note).find(n=>n.tag==="details"&&n.children[0].textContent==="Coverage by library and role");
    assert.ok(panel);
    assert.ok(all(panel).some(n=>n.textContent.startsWith("62 complete benchmark cells · 1 incomplete · 12 untested.")));
    const select=all(panel).find(n=>n.tag==="select");
    assert.equal(select.children.length,8);
    const selectedRows=()=>all(panel).find(n=>n.tag==="tbody").children;
    for(const option of select.children){
      select.value=option.value;select.onchange();
      const [group,role]=option.value.split(" · ");
      const cases=data.rows.filter(r=>(r.scheduled?"Original":"Additional")===group&&
        (role==="all roles"||(r.role==="pair"?"directed pairs":r.role)===role));
      const title=all(panel).find(n=>n.tag==="caption").textContent;
      assert.equal(title,option.value+" · "+cases.length+" protocol cases");
      const rows=selectedRows();
      assert.equal(rows.length,6);
      const sums=Array(5).fill(0);
      for(const tr of rows){
        const [status,...values]=tr.children.map(n=>n.textContent);
        assert.equal(values.length,5);
        Object.keys(data.versions).forEach((actor,i)=>{
          const count=cases.filter(c=>c.actor===actor&&(c.status===status||status==="Total")).length;
          assert.equal(values[i],String(count));
          if(status==="Total")assert.equal(sums[i],count);
          else sums[i]+=count;
        });
      }
      assert.equal(sums.reduce((a,b)=>a+b,0),cases.length);
    }
    const latest=data.protected_cpu.campaigns.find(c=>c.name==="metadata-1cb9dfc");
    const timed=[...latest.comparisons,...data.two_clients.comparisons,...data.five_native.comparisons].flatMap(c=>Object.values(c.totals).map(t=>t.timing===8?"PASS":"FAIL"));
    const missing=data.five_native.comparisons.flatMap(c=>Object.values(c.blocked));
    for(const b of missing)timed.push(b.status);
    assert.equal(timed.length,18);
    assert.ok(all(ids.note).some(e=>e.textContent.includes("aiocoap · timing FAIL on 7 completed windows")));
    assert.ok(!all(ids.note).some(e=>e.textContent.includes("aiocoap · BLOCKED")));
    assert.ok(ids.intro.textContent.includes("native Coaptic clients"));
    const cpuNotes=all(ids.rows).filter(n=>n.textContent==="Coaptic CPU inconclusive");
    assert.ok(cpuNotes.length>=4&&cpuNotes.every(n=>n.className==="dim"));
    filter("1cb9dfc");assert.equal(rows(),18);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="Not tested").length,12);
    filter("HOST-FIVE-C1-200");assert.equal(rows(),10);
    assert.equal(all(ids.rows).filter(n=>n.href?.startsWith("five-native/")).length,80);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="Not tested").length,0);
    filter("HOST-TWO-C1-200");assert.equal(rows(),4);
    assert.equal(all(ids.rows).filter(n=>n.href?.startsWith("two-native/")).length,32);
    filter("Established CON GET");assert.equal(rows(),4);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="Not tested").length,6);
    assert.equal(all(ids.rows).filter(n=>n.href?.includes("/metadata-1cb9dfc/")).length,32);
    filter("");
    const buttons=()=>all(ids.rows).filter(e=>e.tag==="button");
    assert.equal(rows(),546);
    assert.ok(ids.intro.textContent.includes("prevent ranking"));
    assert.equal(buttons().length,483);
    assert.equal(buttons().filter(e=>e.textContent==="PASS (ignored)").length,15);
    assert.equal(buttons().filter(e=>e.textContent==="PASS (filtered)").length,10);
    const actors=Object.keys(data.versions);
    assert.ok(ids.rows.children.every(row=>row.children.length===6));
    assert.equal(all(ids.rows).filter(e=>e.className==="relativeBar").length,63-missing.length);
    assert.equal(ids.statusTitle.textContent,"Protocol result");
    for(const role of ["client","server","pair"]){
      filter(role);
      assert.equal(buttons().length,data.rows.filter(r=>r.role===role).length);
      assert.equal(rows()-buttons().length,role==="server"?63:0);
    }
    filter("timed FAIL");assert.equal(rows(),3+timed.filter(x=>x==="FAIL").length);
    for(const outcome of ["PASS","FAIL","NOT TESTED","NOT IMPLEMENTED","PARTIAL"]){
      filter(outcome);
      assert.equal(buttons().length,data.rows.filter(r=>r.status===outcome).length);
      assert.equal(rows()-buttons().length,data.meta_field.results.filter(r=>r.timing===outcome).length+timed.filter(x=>x===outcome).length);
    }
    filter("1efed8b");assert.equal(rows(),5);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-meta-field.json.gz").length,50);
    for(const [grade,n] of [["CPU ineligible",3],["CPU unresolved",2]])assert.equal(
      all(ids.rows).filter(e=>e.tag==="small"&&String(e.textContent).startsWith(grade)).length,n);
    assert.equal(all(ids.rows).filter(n=>n.textContent.endsWith("timed FAIL")).length,3);
    filter("72ef786");assert.equal(rows(),40);
    filter("");
    for(const b of buttons()){
      b.onclick();
      assert.ok(ids.detail.open);
      const title=ids.info.children[0].textContent,dir=ids.info.children[1].textContent;
      const [actor,server]=dir.split(" → ");
      assert.ok(b["aria-label"].includes(title.split(" · ")[0])&&b["aria-label"].includes(actor));
      if(server)assert.ok(b["aria-label"].includes("→ "+server));
      assert.ok(all(ids.info).some(e=>e.tag==="a"&&e.href.endsWith(".json")));
      ids.close.onclick();
    }
    filter("I-DISCOVERY-QUERY");
    assert.equal(buttons().filter(e=>e.textContent==="PASS (ignored)").length,12);
    assert.equal(buttons().filter(e=>e.textContent==="PASS (filtered)").length,8);
    filter("(ignored)");assert.equal(rows(),15);
    for(const actor of actors){
      filter(" "+actor.toUpperCase()+" ");
      const eligible=data.rows.filter(r=>r.actor===actor||r.server===actor);
      assert.equal(rows(),eligible.length+(["coaptic","libcoap"].includes(actor)?15:11));
      assert.equal(buttons().length,eligible.length);
      for(const b of buttons()){
        b.onclick();
        assert.ok(ids.info.children[1].textContent.split(" → ").includes(actor));
        ids.close.onclick();
      }
    }
    filter("benchmark");
    for(const option of ids.measure.children){
      ids.measure.value=option.value;ids.measure.onchange();
      assert.equal(rows(),63);
      assert.equal(all(ids.rows).filter(e=>e.tag==="details").length,63);
      if(option.value==="idle"){
        assert.equal(all(ids.rows).filter(e=>e.tag==="summary"&&e.textContent==="Unresolved").length,63-missing.length);
        assert.equal(all(ids.rows).filter(e=>e.textContent==="CPU ticks 0, 0, 0, 0, 0, 0, 0, 0, 0, 0").length,5);
      }
      for(const row of ids.rows.children){
        const name=row.children[0].textContent;
        for(const [i,cell] of row.children.slice(1).entries()){
          if(name.startsWith("Two clients · ")||name.startsWith("Shared GET · ")){
            const five=name.startsWith("Shared GET · "),m=five?data.five_native:data.two_clients;
            const label=five?"Shared GET · ":"Two clients · ";
            const kind=actors[i]==="coaptic"?"coaptic-async":actors[i];
            if(!five&&!["coaptic-async","libcoap"].includes(kind)){
              assert.equal(cell.textContent,"Not tested");
              assert.equal(cell.children.length,0);
              continue;
            }

            const wins=m.windows.filter(w=>w.server===kind&&name===label+w.size+" B");
            if(five)assert.ok(all(cell).some(e=>e.textContent===m.policy.versions[kind]));
            if(wins.some(w=>w.interrupted)){
              assert.ok(all(cell).some(e=>e.textContent==="CPU inconclusive"));
              assert.ok(all(cell).some(e=>e.textContent==="7/7 observed windows at all CPU floors."));
              assert.equal(cell.children[0].children[0].textContent,"Incomplete");
              assert.ok(all(cell).some(e=>e.textContent===(wins.some(w=>!w.interrupted&&!w.timing)?"Timing FAIL":"Timing BLOCKED")));
              assert.deepEqual(all(cell).filter(e=>e.tag==="a").map(e=>e.href),wins.map(w=>w.evidence));
              continue;
            }
            if(option.value==="driver_cpu")assert.ok(all(row.children[0]).some(n=>n.textContent.includes("Combined Coaptic client CPU")));
            assert.equal(wins.length,8);
            const k=option.value;
            const sorted=wins.map(w=>{
              const {left:l,right:r}=w.clients,s=w.costs.server;
              return {scheduled:Math.max(l.scheduled_p99_ns,r.scheduled_p99_ns),
                p99:Math.max(l.service_p99_ns,r.service_p99_ns),
                jitter:Math.max(l.jitter_ns,r.jitter_ns),
                misses:l.late+r.late,n:l.completed+r.completed,hz:w.completed*1e9/w.wall_ns,
                server_cpu:s.cpu_ns/w.completed,driver_cpu:(w.costs.left.cpu_ns+w.costs.right.cpu_ns)/w.completed,
                private:s.private_after/2**20,rss:s.peak_wset/2**20,idle:s.idle_cpu_ns*1000/w.idle_ns}[k];
            }).sort((a,b)=>a-b);
            const scale=["scheduled","p99","jitter","server_cpu","driver_cpu"].includes(k)?1000:1;
            const value=["n","misses"].includes(k)?sorted.reduce((a,b)=>a+b):(sorted[3]+sorted[4])/(2*scale);
            const low=wins.some(w=>k==="idle"?w.costs.server.idle_cpu_ns<20*15625000:
              k==="driver_cpu"?w.costs.left.ticks<20||w.costs.right.ticks<20:
              k==="server_cpu"&&w.costs.server.ticks<20);
            assert.equal(cell.children[0].children[0].textContent,low?"Unresolved":
              value.toLocaleString("en-US",{maximumFractionDigits:3}));
            assert.deepEqual(all(cell).filter(n=>n.tag==="a").map(n=>n.href),wins.map(w=>w.evidence));
            continue;
          }
          if(name.startsWith("OSCORE · ")){
            assert.ok(row.children[0].children.some(n=>n.textContent==="libcoap 4.3.5b · 851533c3"));
            const kind=actors[i]==="coaptic"?"coaptic-async":actors[i];
            if(!["coaptic-async","libcoap"].includes(kind)){
              assert.equal(cell.textContent,"Not tested");
              assert.equal(cell.children.length,0);
              continue;
            }
            const wins=latest.windows.filter(w=>w.kind===kind&&name==="OSCORE · "+w.size+" B");
            assert.equal(wins.length,8);
            const k=option.value;
            const samples=wins.map(w=>({
              scheduled:w.scheduled_p99_ns,p99:w.service_p99_ns,jitter:w.scheduled_jitter_ns,
              misses:w.scheduled_misses,n:w.completed,hz:w.completed*1e9/w.elapsed_ns,
              server_cpu:w.server.cpu_ns/w.completed,driver_cpu:w.client.cpu_ns/w.completed,
              private:w.server.private_after/2**20,rss:w.server.peak_wset/2**20,
              idle:w.server.idle_cpu_ns*1000/w.idle_ns
            }[k])).sort((a,b)=>a-b);
            const scale=["scheduled","p99","jitter","server_cpu","driver_cpu"].includes(k)?1000:1;
            const value=["n","misses"].includes(k)?samples.reduce((a,b)=>a+b):(samples[3]+samples[4])/(2*scale);
            const low=k==="idle"?wins.some(w=>w.server.idle_cpu_ns<20*15625000):
              k.endsWith("_cpu")&&wins.some(w=>w[k==="server_cpu"?"server":"client"].ticks<20);
            assert.equal(cell.children[0].children[0].textContent,low?"Unresolved":
              value.toLocaleString("en-US",{maximumFractionDigits:3}));
            assert.deepEqual(all(cell).filter(n=>n.tag==="a").map(n=>n.href),wins.map(w=>w.evidence));
            continue;
          }
          if(name==="Block1 · 97 pairs/s"){
            const wins=data.meta_field.windows.filter(w=>w.actor===actors[i]&&w.arm!=="pilot");
            const k=option.value;
            const sorted=wins.map(w=>({
              scheduled:w.p99,p99:w.sent_p99,jitter:w.p99-w.p50,
              misses:w.misses,n:w.verified,hz:w.verified*1e9/w.elapsed_ns,
              server_cpu:w.server.cpu_ns/1000/w.verified,driver_cpu:w.driver.cpu_ns/1000/w.verified,
              private:w.server.private/2**20,rss:w.server.peak_working/2**20,
              idle:w.server.idle_ns*1000/w.idle_ns
            }[k])).sort((a,b)=>a-b);
            // Take the median of integer ns before converting the unit at a half-ns tie.
            const scale=["scheduled","p99","jitter"].includes(k)?1000:1;
            const value=["n","misses"].includes(k)?sorted.reduce((a,b)=>a+b):(sorted[4]+sorted[5])/(2*scale);
            const low=k==="idle"?wins.some(w=>w.server.idle_ns<20*15625000):
              k.endsWith("_cpu")&&wins.some(w=>w[k.split("_")[0]].ticks<20);
            assert.equal(cell.children[0].children[0].textContent,low?"Unresolved":
              value.toLocaleString("en-US",{maximumFractionDigits:3}));
            assert.deepEqual(all(cell).filter(e=>e.tag==="code").map(e=>e.textContent),
              wins.map(w=>" #/windows/"+w.index));
            if(k==="jitter")assert.ok(all(row.children[0]).some(n=>n.textContent.includes("Scheduled pair")));
            if(k==="p99")assert.ok(all(row.children[0]).some(n=>n.textContent.includes("First send to counter")));
            continue;
          }
          const r=data.servers.rows.find(v=>v.name===name&&v.actor===actors[i]);
          const low=r.values.ticks[option.value]?.some(t=>t<data.servers.minimum_ticks);
          const value=r.values[option.value][0].toLocaleString("en-US",{maximumFractionDigits:3});
          assert.equal(cell.children[0].children[0].textContent,low?"Unresolved":value);
        }
      }
    }
    ids.status.value="FAIL";filter("");assert.equal(rows(),50);
    assert.ok(ids.measureLabel.hidden);
    assert.ok(!ids.intro.textContent.includes("offered load"));
    ids.status.value="NOT TESTED";filter("");assert.equal(rows(),90);
    ids.status.value="All";filter("I-GET");assert.equal(rows(),20);
    filter("benchmark");assert.equal(rows(),63);
    ids.measure.value="scheduled";
  }
  if(tab.textContent==="Gaps"){
    const buttons=()=>all(ids.rows).filter(e=>e.tag==="button");
    assert.equal(rows(),data.open.length+data.gate.axes.length);
    assert.equal(buttons().length,90);
    let links=0;
    for(const b of buttons()){
      b.onclick();assert.ok(ids.detail.open);
      assert.ok(all(ids.info).some(n=>n.tag==="b"&&n.textContent.startsWith(b.textContent.split(" ")[0])));
      links+=all(ids.info).filter(n=>n.href?.startsWith("rs-direct-")).length;
      ids.close.onclick();
    }
    assert.equal(links,14);
    filter("S-EDHOC-COMBINED");assert.equal(buttons().length,20);
    assert.ok(!all(ids.rows).some(n=>String(n.textContent).includes("Optional coap-rs mapping")));
    filter("Optional coap-rs mapping");assert.equal(buttons().length,8);
    filter("go-coap 3.6.0 → coaptic");assert.equal(buttons().length,4);
    filter("S-PERSISTENCE");assert.equal(buttons().length,10);
  }
  if(tab.textContent==="CPU calibration"){
    assert.equal(rows(),8);
    const samples=()=>all(ids.rows).filter(n=>n.href==="block1-phase.json.gz");
    assert.equal(samples().length,64);
    assert.ok(ids.rows.children.every(r=>r.children.length===13&&r.children[3].textContent===0));
    filter("spread");assert.equal(rows(),4);
    filter("Coaptic ready");assert.equal(rows(),4);
    filter("libcoap 4.3.5 server");assert.equal(rows(),2);
    assert.equal(samples().length,16);
    filter("eff5941");assert.equal(rows(),8);
    filter("Unresolved");assert.equal(rows(),8);
  }
  if(tab.textContent==="Go versions"){
    assert.equal(rows(),40);
    const selected=()=>ids.rows.children;
    const cell=(row,i)=>all(row.children[i]);
    const links=(r,i)=>cell(r,i).filter(x=>x.tag==="a").map(x=>x.href);
    const original=r=>cell(r,1).find(x=>x.tag==="button");
    const show=(row,i)=>cell(row,i).map(n=>n.textContent).join(" ");
    assert.equal(selected().filter(r=>original(r).textContent==="NOT TESTED").length,24);
    assert.equal(ids.head.children[0].children[1].textContent,"Original schedule");
    filter("3.6.0");assert.equal(rows(),12);
    filter("3.9.2");assert.equal(rows(),10);
    filter("1.0.2");assert.equal(rows(),8);
    ids.status.value="PASS";filter("go-coap");assert.equal(rows(),0);
    ids.status.value="NOT TESTED";filter("go-coap");assert.equal(rows(),12);
    ids.status.value="All";filter("S-OSCORE-INTEROP");assert.equal(rows(),20);
    const directions=selected().filter(r=>links(r,2).length);
    assert.equal(directions.length,6);
    for(const r of directions){
      const pair=r.children[0].textContent.split(" · ")[1];
      const id=pair.replace("go-coap","plgd-3.9.2").replace(" → ","->");
      const py=id.includes("aiocoap");
      assert.deepEqual(links(r,2),py?["plgd-python.json"]:["plgd-before.json","plgd-after.json","plgd-q-receipt.json","plgd-window.json.gz","plgd-meta.json.gz"]);
      assert.ok(show(r,2).includes("#/runs/"+id+(py?"":"~1oscore")));
      assert.ok(show(r,3).includes("#/rows/"+id.replace("plgd-3.9.2","aq-oscore")));
      assert.equal(show(r,2).includes("Coaptic dc685f9"),id.includes("coaptic"));
      assert.equal(original(r).textContent,"NOT TESTED");
      original(r).onclick();assert.ok(ids.detail.open);
      assert.equal(all(ids.info).filter(n=>n.href).length,1);
      ids.close.onclick();
    }
    filter("S-OSCORE-KAT");assert.equal(rows(),10);
    for(const role of ["client","server"]){
      const r=selected().find(row=>row.children[0].textContent.endsWith("go-coap "+role));
      assert.equal(links(r,2).length,role==="client"?3:1);
      assert.equal(links(r,2).at(-1),"plgd-roles.json");
      assert.ok(show(r,2).includes("#/observations/"+(role==="client"?0:1)));
      assert.equal(links(r,3).length,1);
      assert.ok(show(r,3).includes(role==="client"?"C.1.1":"C.1.2"));
    }
    filter("P-QBLOCK");assert.equal(rows(),10);
    for(const role of ["client","server"]){
      const r=selected().find(row=>row.children[0].textContent.endsWith("go-coap "+role));
      assert.equal(links(r,2).length,20);
      assert.equal(links(r,2).filter(e=>e==="plgd-meta.json.gz").length,4);
      assert.equal(links(r,3).length,0);
      for(const peer of ["coaptic","libcoap"])for(const flow of ["upload","large"]){
        const key=(role==="client"?"plgd-3.9.2->"+peer:peer+"->plgd-3.9.2")+"~1"+flow;
        assert.equal(show(r,2).split(key).length-1,5);
      }
      assert.equal(show(r,2).includes("FAIL · coaptic · Q-Block1 POST · 25207ac"),role==="client");
      assert.ok(show(r,2).includes("PASS · coaptic · Q-Block1 POST · dc685f9"));
    }
    filter("FAIL");assert.equal(rows(),2);
    ids.status.value="PASS";filter("FAIL");assert.equal(rows(),0);
    ids.status.value="NOT TESTED";filter("");assert.equal(rows(),24);
    ids.status.value="All";filter("coap-rs");assert.equal(rows(),12);
    assert.ok(selected().every(r=>!links(r,2).length&&!links(r,3).length));
  }
  if (tab.textContent === "Current Block2") {
    assert.equal(rows(),6);
    const wires=all(ids.rows).filter(n=>n.tag==="a" && n.href.endsWith(".bin.gz"));
    assert.equal(new Set(wires.map(n=>n.href)).size,36);
    assert.ok(wires.every(n=>n.href.includes("blocks-current/")));
    for(const row of data.current_blocks.rows){
      filter(row.label);assert.equal(rows(),1);
      const fields=all(ids.rows).filter(n=>n.tag==="td").map(n=>String(n.textContent));
      for(const v of [row.complete+" / 6",row.late+" / "+row.verified,String(row.partial_prefix),row.prefix_late+" / "+row.partial_prefix,row.unverified+" / "+row.planned,row.direction,row.reason]){
        assert.ok(fields.includes(v),row.label+" missing "+v);
      }
    }
    filter("3.9.2");assert.equal(rows(),1);
    filter("3.6.0");assert.equal(rows(),0);
    filter("");
  }
  if (tab.textContent === "Sustained Block2") {
    filter("3.6.0");assert.equal(rows(),1);
    for(const value of ["5 / 6","15240","2000","1455 / 2000","1048 / 18288","11500 / 15240"]){
      assert.ok(all(ids.rows).some(n=>n.tag==="td" && String(n.textContent)===value));
    }
    filter("");
    assert.equal(rows(),6);
    assert.equal(all(ids.rows).filter(n=>n.tag==="summary" && n.textContent.startsWith("Round ")).length,36);
    assert.equal(all(ids.rows).filter(n=>n.tag==="a" && n.href.endsWith(".bin.gz")).length,36);
    filter("repeat");assert.equal(rows(),1);
  }
  if (tab.textContent === "OSCORE CPU") {
    assert.equal(rows(),18);
    const trials=()=>all(ids.rows).filter(n=>n.tag==="a" && n.href.endsWith(".json.gz"));
    assert.equal(trials().length,144);
    assert.equal(all(ids.note).filter(n=>n.href==="catchup-clock.json").length,1);
    assert.ok(all(ids.note).some(n=>n.tag==="p"&&n.textContent.includes("max lag 473.4108 ms · max gap 37.1304 ms")));
    assert.equal(all(ids.note).filter(n=>n.tag==="p"&&n.textContent.includes("always minus skip")).length,4);
    assert.equal(new Set(trials().map(n=>n.href)).size,144);
    assert.equal(all(ids.note).filter(n=>n.tag==="a" && n.href.endsWith(".json.gz")).length,33);
    filter("4096");assert.equal(rows(),8);
    assert.equal(trials().length,64);
    filter("libcoap");assert.equal(rows(),9);
    filter("coaptic-async");assert.equal(rows(),9);
    const memory=all(ids.note).filter(n=>n.tag==="tr"&&n.children.length===5);
    assert.equal(memory.length,15);
    const brackets=all(ids.note).filter(n=>n.tag==="tr"&&n.children.length===7);
    assert.equal(brackets.length,9);
    assert.equal(brackets.filter(n=>n.children[3].textContent==="1530").length,2);
    assert.equal(memory.filter(n=>n.children[4].textContent==="-120").length,2);
    filter("metadata-1cb9dfc");assert.equal(rows(),4);
    assert.equal(trials().length,32);
    const split=all(ids.rows).filter(n=>n.tag==="p"&&n.textContent.startsWith("Late GETs ·"));
    assert.equal(split.length,36);
    assert.ok(split.some(n=>n.textContent==="Late GETs · start only 1437 · service only 160 · both 83 · sum only 835"));
    assert.ok(trials().every(n=>n.href.includes("/metadata-1cb9dfc/")));
    filter("25207ac");assert.equal(rows(),6);
    assert.equal(trials().length,48);
    filter("resolution-25207ac");assert.equal(rows(),2);
    assert.equal(trials().length,16);
    assert.ok(trials().every(n=>n.href.includes("/resolution-25207ac/")));
    filter("candidate-25207ac");assert.equal(rows(),4);
    assert.equal(trials().length,32);
    filter("2bcc976");assert.equal(rows(),8);
    for (const id of ["run-1","run-2","candidate-25207ac"]) {
      filter(id);assert.equal(rows(),4);
      assert.equal(trials().length,32);
      assert.ok(trials().every(n=>n.href.includes("/"+id+"/")));
      assert.equal(trials().filter(n=>n.href.endsWith(".incomplete.json.gz")).length,id==="run-1"?1:0);
    }
  }
  if(tab.textContent==="Table memory"){
    assert.equal(rows(),32);
    assert.equal(all(ids.rows).filter(n=>n.tag==="a").length,64);
    filter("service-allocated");assert.equal(rows(),4);
    const cells=()=>all(ids.rows).filter(n=>n.tag==="td").map(n=>String(n.textContent));
    assert.equal(cells().filter(v=>v==="-72").length,4);
    for(const v of ["+16","+20"])assert.equal(cells().filter(x=>x===v).length,2);
  }
  if(tab.textContent==="Fixed profiles"){
    assert.equal(rows(),32);
    const cells=()=>all(ids.rows).filter(n=>n.tag==="td").map(n=>String(n.textContent));
    assert.equal(cells().filter(v=>v==="passed").length,6);
    assert.equal(cells().filter(v=>v==="unsupported").length,26);
    for(const [q,count] of [["C4",12],["small-observe",4],["coaptic-async",16],["oscore",16],["service-allocated",4]]){
      filter(q);assert.equal(rows(),count,q);
    }
    for(const n of ["282000","312712","312736"])assert.ok(cells().includes(n));
  }
  if(tab.textContent==="Block1 reuse"){
    const cells=()=>all(ids.rows).map(n=>String(n.textContent));
    assert.equal(rows(),24);
    for(const file of ["block1-return.json.gz","block1-size1.json.gz","block1-reuse.json.gz"])
      assert.equal(all(ids.rows).filter(n=>n.href===file).length,26);
    filter("472b188");assert.equal(rows(),8);
    assert.ok(cells().includes("stored"));
    filter("a790b3e");assert.equal(rows(),8);
    assert.ok(cells().map(String).includes("4096"));
    assert.ok(cells().includes("Absent"));
    filter("4.08");assert.equal(rows(),1);
    filter("4.13");assert.equal(rows(),5);
    filter("Coaptic");assert.equal(rows(),12);
    filter("new-one");assert.equal(rows(),3);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,4);
  }
  if(tab.textContent==="Paired Block1"){
    assert.equal(rows(),37);
    const meters=all(ids.blockBars).filter(n=>n.tag==="meter");
    const live=data.uploads.runs.find(run=>run.name==="recovered").summary;
    assert.equal(meters.length,8);
    for(const [i,m] of meters.entries()){
      assert.equal(m.value,live[i].p99_ns);
      assert.equal(m.max,Math.max(...live.map(row=>row.p99_ns)));
      assert.equal(live[i].groups,80);
      assert.equal(live[i].p99_ns,Math.max(...live[i].p99_range_ns));
    }
    assert.equal(all(ids.rows).filter(n=>n.href?.startsWith("block1-")).length,270);
    filter("recovered");assert.equal(rows(),8);assert.ok(ids.blockBars.hidden);
    filter("472b188");assert.equal(rows(),8);
    filter("c827021");assert.equal(rows(),8);
    filter("candidate");assert.equal(rows(),8);
    filter("polling");assert.equal(rows(),8);
    filter("sleep");assert.equal(rows(),6);
    filter("4.08");assert.equal(rows(),3);
    filter("current");assert.equal(rows(),7);
    filter("Coaptic");assert.equal(rows(),17);
    filter("coap-rs");assert.equal(rows(),5);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,5);
  }
  if(tab.textContent==="First protected PUT"){
    assert.equal(rows(),32);
    assert.equal(all(ids.rows).filter(n=>n.href==="first-put-1.json").length,32);
    filter("initiator");assert.equal(rows(),16);
    filter("repeat");assert.equal(rows(),16);
    filter("f90a27c");assert.equal(rows(),16);
    filter("e07fcad");assert.equal(rows(),16);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="PASS").length,16);
    assert.ok(all(ids.note).some(n=>String(n.textContent).includes("12.539 [10.926, 18.639]")));
  }
  if(tab.textContent==="Direct EDHOC"){
    assert.equal(rows(),7);
    for(const [name,count] of [["FAIL",2],["BLOCKED",1],["PARTIAL",4],["PASS",0]]){
      ids.status.value=name;ids.status.onchange();assert.equal(rows(),count);
    }
    ids.status.value="All";ids.status.onchange();
    filter("wildcard");assert.equal(rows(),1);
    filter("repeat");assert.equal(rows(),3);
    filter("aiocoap");assert.equal(rows(),3);
    filter("Coaptic");assert.equal(rows(),4);
    assert.equal(all(ids.rows).filter(n=>n.href==="rs-direct-2.json").length,2);
  }
  if(tab.textContent==="Capacity reuse"){
    assert.equal(rows(),70);
    assert.equal(all(ids.note).filter(n=>n.href==="metadata-tests.json.gz").length,1);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-size.json.gz").length,14);
    for(const arm of ["depth","four"])assert.equal(all(ids.rows).filter(n=>n.href==="block1-meta-"+arm+".json.gz").length,14);
    assert.ok(all(ids.note).some(n=>String(n.textContent).includes("28 of 28 trials matched")));
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-reclaim.json.gz").length,14);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-four.json.gz").length,14);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="Drain").length,70);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,52);
    filter("Size1");assert.equal(rows(),14);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,8);
    assert.ok(ids.note.textContent.includes("878 of 878"));
    filter("1efed8b");assert.equal(rows(),42);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,30);
    for(const sz of [35480,40248,31032,45016,32728])assert.equal(all(ids.rows).filter(n=>Number(n.textContent)===sz).length,sz===40248?6:sz===31032||sz===35480?2:4);
    filter("short4");assert.equal(rows(),6);
    assert.equal(all(ids.rows).filter(n=>Number(n.textContent)===32768).length,2);
    filter("Repeat");assert.equal(rows(),14);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,8);
    filter("4.13");assert.equal(rows(),18);
    filter("coap-rs");assert.equal(rows(),10);
    for(const tr of ids.rows.children){
      assert.deepEqual(tr.children.slice(1,4).map(n=>n.textContent),["FAIL","FAIL","FAIL"]);
      assert.equal(Number(tr.children[8].textContent),75);
    }
    filter("three");assert.equal(rows(),10);
    for(const tr of ids.rows.children){
      assert.deepEqual(tr.children.slice(1,4).map(n=>n.textContent),["PASS","PASS","FAIL"]);
    }
  }
  if(tab.textContent==="Five-server PUTs"){
    assert.equal(rows(),10);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-meta-field.json.gz").length,55);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-field.json.gz").length,55);
    assert.equal(all(ids.note).filter(n=>n.href==="block1-rest.json.gz").length,10);
    const crossings=all(ids.note).filter(n=>n.tag==="tr"&&n.children.length===8);
    assert.equal(crossings.length,11);
    assert.ok(all(ids.rows).some(n=>String(n.textContent).includes("1058 already late by the first stamp, including 1058 previous-pair overruns.")));
    const values=crossings.slice(1).map(r=>r.children.map(c=>c.textContent));
    assert.deepEqual(values.find(r=>r[0]==="go-coap · 1efed8b"),
        ["go-coap · 1efed8b","1794","1058","0","1","415","320","78 [42, 217]"]);
    assert.deepEqual(values.find(r=>r[0]==="aiocoap · 18909fa"),
        ["aiocoap · 18909fa","4865","4525","0","1","169","170","511.5 [74, 512]"]);
    assert.equal(all(ids.rows).filter(n=>String(n.textContent).startsWith("Late at previous pair")).length,110);
    assert.equal(all(ids.note).filter(n=>n.className==="relativeBar").length,10);
    assert.ok(all(ids.note).some(n=>n.textContent.includes("missed 510 of 512 pair deadlines")));
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("fresh pair PASS")));
    assert.equal(all(ids.note).filter(n=>n.href==="BLOCK1.md").length,1);
    assert.ok(ids.rows.children.every(r=>r.children.length===10));
    filter("coap-rs");assert.equal(rows(),2);
    for(const r of ids.rows.children)assert.deepEqual(r.children.slice(1,3).map(n=>n.textContent),["FAIL","FAIL"]);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-field.json.gz").length,11);
    filter("aiocoap");assert.equal(rows(),2);
    assert.equal(all(ids.rows).filter(n=>n.tag==="p"&&n.textContent.includes("launcher ·")).length,22);
    filter("1efed8b");assert.equal(rows(),5);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-field.json.gz").length,0);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-meta-field.json.gz").length,55);
    filter("18909fa");assert.equal(rows(),5);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-meta-field.json.gz").length,0);
  }
  if(tab.textContent==="Long CPU"){
    assert.equal(ids.paceLabel.hidden,false);
    assert.equal(ids.paceRun.value,"18909fa");
    assert.equal(rows(),36);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-repeat.json.gz").length,32);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-repeat-pilot.json.gz").length,4);
    assert.equal(all(ids.note).filter(n=>n.tag==="strong"&&n.textContent.includes("timing ")).length,2);
    assert.equal(all(ids.note).filter(n=>n.tag==="tr").length,5);
    assert.equal(all(ids.rows).filter(n=>n.tag==="p"&&n.textContent.includes("already late at first send")).length,32);
    ids.paceRun.value="9b7fe6d";ids.paceRun.onchange();
    assert.ok(ids.intro.textContent.includes("9b7fe6d"));
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-repeat.json.gz").length,0);
    assert.equal(all(ids.note).filter(e=>e.tag==="summary"&&e.textContent.includes("0/8 exceeded repeat variation")).length,4);
    assert.ok(all(ids.note).some(e=>e.textContent.includes("driver · CPU and cycles gave opposite signs in 1 of 8")));
    assert.ok(all(ids.note).some(e=>e.textContent.includes("server · CPU and cycles gave opposite signs in 0 of 8")));
    assert.equal(rows(),36);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-pace.json.gz").length,32);
    filter("pilot");assert.equal(rows(),4);
    filter("repeat");assert.equal(rows(),16);
    filter("driver");assert.equal(rows(),18);
    filter("libcoap");assert.equal(rows(),18);
    filter("full");assert.equal(rows(),32);
    assert.equal(all(ids.rows).filter(n=>Number(n.textContent)===3072).length,32);
  }
  if(tab.textContent==="Upload order"){
    assert.equal(rows(),15);
    for(const file of ["block1-shared-port","block1-middle-first","block1-first-first"])
      assert.equal(all(ids.rows).filter(n=>n.href===file+".json.gz").length,30);
    assert.equal(all(ids.note).filter(n=>n.tag==="tr").length,16);
    assert.equal(all(ids.rows).filter(n=>n.textContent.startsWith("Worker KiB")).length,90);
    const cells=()=>all(ids.rows).filter(n=>n.tag==="summary").map(n=>n.textContent);
    assert.equal(cells().filter(s=>s==="2 / 2").length,37);
    assert.equal(cells().filter(s=>s==="0 / 2 · wrong lane").length,2);
    assert.equal(cells().filter(s=>s==="0 / 2 · no effect").length,6);
    ids.status.value="FAIL";filter("");assert.equal(rows(),3);
    assert.ok(ids.rows.children.every(r=>r.children[0].textContent.includes("coap-rs")&&r.children[5].textContent==="6 / 6"&&r.children[6].textContent==="0 / 6"));
    filter("wrong lane");assert.equal(rows(),1);
    assert.equal(ids.rows.children[0].children[1].textContent,"3rd");
    assert.equal(ids.rows.children[0].children[2].textContent,"—");
    assert.equal(all(ids.rows).filter(n=>n.tag==="a").length,4);
    filter("no effect");assert.equal(rows(),2);
    ids.status.value="PASS";filter("coap-rs");assert.equal(rows(),0);
    filter("1e43e51");assert.equal(rows(),3);
    ids.status.value="All";filter("middle-first");assert.equal(rows(),15);
    assert.equal(cells().length,15);
    assert.equal(all(ids.rows).filter(n=>n.tag==="a").length,30);
  }
  if(tab.textContent==="Upload identity"){
    assert.equal(rows(),90);
    for(const file of ["block1-marked","block1-shared-port","block1-shared-tag"])
      assert.equal(all(ids.rows).filter(n=>n.href===file+".json.gz").length,30);
    assert.equal(all(ids.note).filter(n=>n.textContent==="2 / 6 / 0").length,1);
    ids.status.value="FAIL";filter("");assert.equal(rows(),18);
    assert.ok(ids.rows.children.every(r=>r.children[0].children[0].children[0].textContent.includes("coap-rs")));
    assert.ok(ids.rows.children.every(r=>r.children[2].textContent==="FAIL"&&Number(r.children[3].textContent)===60));
    filter("missed");assert.equal(rows(),4);
    assert.ok(ids.rows.children.every(r=>r.children[1].textContent==="shared-port"&&r.children[4].textContent==="no"&&r.children[5].textContent==="yes"));
    ids.status.value="PASS";filter("coap-rs");assert.equal(rows(),0);
    filter("coaptic");assert.equal(rows(),18);
    ids.status.value="All";filter("1e43e51");assert.equal(rows(),18);
    filter("shared-tag");assert.equal(rows(),30);
    filter("shared-port");assert.equal(rows(),30);
  }
  if(tab.textContent==="Upload depth"){
    assert.equal(rows(),52);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,20);
    filter("Window");assert.equal(rows(),14);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-window.json.gz").length,14);
    for(const size of [35504,40280,31064]){
      assert.equal(all(ids.rows).filter(n=>Number(n.textContent)===size).length,2);
    }
    filter("Compact");assert.equal(rows(),14);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-q-receipt.json.gz").length,14);
    for(const size of [35528,40312,31096]){
      assert.equal(all(ids.rows).filter(n=>Number(n.textContent)===size).length,2);
    }
    filter("Depth");assert.equal(rows(),14);
    filter("Original");assert.equal(rows(),10);
    filter("4.13");assert.equal(rows(),8);
    filter("short");assert.equal(rows(),6);
    assert.ok(all(ids.rows).some(n=>Number(n.textContent)===31128));
    filter("two");assert.equal(rows(),6);
    for(const tr of ids.rows.children){
      assert.equal(tr.children[1].textContent,"PASS");
      assert.equal(tr.children[2].textContent,"FAIL");
    }
    filter("coap-rs");assert.equal(rows(),8);
    filter("aiocoap");assert.equal(rows(),8);
    assert.equal(all(ids.rows).filter(n=>n.href==="block1-depth.json.gz").length,2);
  }
  if(tab.textContent==="Same builds"){
    assert.equal(rows(),6);
    assert.equal(ids.blockBars.hidden,false);
    const bars = all(ids.blockBars).filter(n=>n.role==="img");
    assert.equal(bars.length,6);
    const outcomes=[[18286,2,0],[18288,0,0],[15144,3144,0],[18288,0,0],[0,16316,1972],[18288,0,0]];
    for(const [i,b] of bars.entries()){
      assert.deepEqual(b.children.map(c=>Math.round(parseFloat(c.style.width)*18288/100)),outcomes[i]);
      assert.equal(b["aria-label"], b.title);
      const numbers=ids.blockBars.children[i+1].children.slice(2).map(n=>Number(n.textContent.replace(",","")));
      assert.deepEqual(numbers,outcomes[i]);
    }
    assert.ok(bars[4].title.includes("4124 confirmed in interrupted windows (4124 late)"));
    filter("aiocoap");assert.equal(rows(),1);
    assert.equal(all(ids.blockBars).filter(n=>n.role==="img").length,1);
    filter("");
    assert.equal(all(ids.rows).filter(x=>x.tag==="b").length,15);
    const values=all(ids.rows).map(x=>String(x.textContent));
    for(const n of ["2 FAIL","8 FAIL","4124 (4124)","1972","7 / 17","351.15","Coaptic lower","Coaptic unresolved"])assert.ok(values.includes(n),n);
    filter("3.9.2");assert.equal(rows(),1);
    filter("fc781eeab");assert.equal(rows(),2);
  }
  if(tab.textContent==="Common rerun"){
    assert.equal(rows(),370);
    assert.equal(all(ids.rows).filter(n=>n.tag==="summary").length,370);
    assert.equal(all(ids.rows).filter(n=>n.tag==="a" && n.href==="common-vector.json").length,2);
    for(const [label,want] of [["FAIL",10],["PASS",182],["NOT TESTED",176],["BLOCKED",2],["All",370]]){
      ids.status.value=label;ids.status.onchange();assert.equal(rows(),want);
    }
    filter("not reached");assert.equal(rows(),5);
    filter("I-BLOCK2-LOSS");assert.equal(rows(),20);
    filter("S-OSCORE-KAT");assert.equal(rows(),10);
  }
  if(tab.textContent==="October 23"){
    const cells=()=>all(ids.rows).filter(n=>n.tag==="summary");
    assert.equal(rows(),72);
    assert.equal(cells().length,504);
    assert.equal(all(ids.rows).filter(n=>n.tag==="small" && n.textContent.startsWith("Raw line ")).length,2520);
    assert.equal(all(ids.rows).filter(n=>n.tag==="small" && n.textContent.includes("readiness Echo")).length,90);
    for(const m of ids.metric.children){
      ids.metric.value=m.textContent;ids.metric.onchange();
      assert.ok(cells().every(c=>!(/NaN|undefined|Infinity/.test(c.textContent))));
    }
    for(const name of ids.driver.children.slice(1)){
      ids.driver.value=name.textContent;ids.driver.onchange();
      assert.equal(rows(),18);
      assert.equal(cells().length,name.textContent.endsWith("UDP")?162:name.textContent.endsWith("OSCORE")?108:72);
    }
    ids.driver.value="All drivers";ids.driver.onchange();
    filter("codec fixture");assert.equal(cells().length,36);
    filter("test DTLS adapter");assert.equal(cells().length,36);
    filter("coaptic-async");assert.equal(cells().length,54);
  }
  if(tab.textContent==="October benchmarks"){
    assert.equal(rows(),72);
    const cells=()=>all(ids.rows).filter(n=>n.tag==="summary");
    assert.equal(cells().length,396);
    assert.equal(all(ids.rows).filter(n=>n.tag==="p" && n.textContent.startsWith("Original comparison excluded")).length,3);
    assert.equal(all(ids.rows).filter(n=>n.tag==="p" && n.textContent.startsWith("Window 0 ")).length,396);
    assert.equal(all(ids.rows).filter(n=>n.tag==="p" && n.textContent.includes(" ms · p99 ")).length,1977);
    assert.equal(cells().filter(n=>n.textContent.includes("invalid")).length,2);
    assert.equal(cells().filter(n=>n.textContent.includes("failed")).length,1);
    for(const m of ids.metric.children){
      ids.metric.value=m.textContent;
      ids.metric.onchange();
      assert.ok(cells().every(c=>!(/NaN|undefined|Infinity/.test(c.textContent))));
    }
    for(const driver of ids.driver.children.slice(1)){
      ids.driver.value=driver.textContent;ids.driver.onchange();
      assert.equal(rows(),18);
      assert.equal(cells().length,driver.textContent.endsWith("UDP")?126:72);
    }
    ids.driver.value="All drivers";ids.driver.onchange();
    filter("PARTIAL");assert.equal(rows(),2);
    filter("FAIL");assert.equal(rows(),1);
    filter("codec fixture");assert.equal(cells().length,36);
    filter("test DTLS adapter");assert.equal(cells().length,36);
  }
  if (tab.textContent === "Profile history") {
    assert.equal(rows(),33);
    assert.equal(all(ids.rows).filter(n=>n.tag==="a" && n.href.endsWith(".json")).length,33);
    for(const [term,count] of [["FAIL",15],["PASS",18],["libedhoc",11],["RFC 9177",11],
                               ["observe-con-q:libcoap->coaptic",6],["issue 115",1]]){
      filter(term);assert.equal(rows(),count,term);
    }
  }
  if (tab.textContent === "Capabilities") {
    for(const [name,version] of Object.entries(data.versions)){
      assert.ok(all(ids.head).some(n=>n.textContent===name+" "+version));
    }
    filter("optional lakers");assert.equal(rows(),1);
    filter("3.6.0");assert.ok(rows()>1);filter("");
    const entries=all(ids.note).filter(n=>n.tag==="a" && n.textContent.startsWith("EID "));
    assert.equal(entries.length,30);
    assert.equal(new Set(entries.map(e=>e.href)).size,30);
    assert.ok(entries.every(e=>e.href==="https://www.rfc-editor.org/errata/eid"+e.textContent.slice(4)));
  }
  if (tab.textContent === "Protected peers") {
    assert.equal(rows(),48);
    assert.equal(all(ids.rows).filter(e=>e.tag==="a").length,48);
    filter("Rust-C/");assert.equal(rows(),6);
    filter("ACK/before/");assert.equal(rows(),4);
    filter("ACK/after/");assert.equal(rows(),4);
    filter("stdio");assert.equal(rows(),20);
    filter("Agreement/");assert.equal(rows(),4);
    filter("Reverse/");assert.equal(rows(),5);
    filter("C-GO/");assert.equal(rows(),8);
    filter("C-GO/udp");assert.equal(rows(),2);
    filter("S-OSCORE-INTEROP");assert.equal(rows(),6);
    filter("S-EDHOC-COAP");assert.equal(rows(),4);
    filter("S-OSCORE-REPLAY");assert.equal(rows(),2);
    filter("NotAProtectedMessage");assert.equal(rows(),1);
  }
  if (tab.textContent === "Provider tests") {
    assert.equal(rows(),13);
    filter("9529");assert.equal(rows(),2);
    filter("8613");assert.equal(rows(),11);
  }
  if (tab.textContent === "Capacity") {
    const trials=data.rows.filter(r=>r.case==="R-CAPACITY").flatMap(r=>r.trials.filter(t=>t.status!=="NOT TESTED"));
    assert.equal(rows(),trials.length);
    assert.equal(all(ids.rows).filter(e=>e.tag==="a").length,trials.length);
    filter("coap-rs client");
    assert.equal(rows(),2);
    assert.ok(all(ids.rows).some(e=>e.textContent==="PASS"));
    assert.ok(all(ids.rows).some(e=>e.textContent==="FAIL"));
    filter("NSTART");
    assert.equal(rows(),3);
  }
  if (tab.textContent === "Client endurance") {
    assert.equal(rows(),10);
    assert.equal(all(ids.rows).filter(e=>e.tag==="summary" && e.textContent.startsWith("Epoch ")).length,600);
    assert.equal(all(ids.rows).filter(e=>e.textContent==="Excluded").length,1);
    filter("run 2");
    assert.equal(rows(),5);
    filter("go-coap");
    assert.equal(rows(),2);
  }
  if (tab.textContent === "Q-Block servers") {
    assert.equal(rows(),9);
    filter("Q2 GET");
    assert.equal(rows(),5);
    filter("go-coap");
    assert.equal(rows(),3);
    assert.ok(all(ids.rows).some(n=>n.textContent==="NOT IMPLEMENTED"));
  }
  if(tab.textContent==="Plugtest"){
    assert.ok(ids.intro.textContent.includes("1efed8b"));
    assert.equal(all(ids.note).filter(n=>n.href==="plug-meta.json.gz").length,3);
    assert.equal(all(ids.rows).filter(n=>n.tag==="small"&&n.textContent.startsWith("18909fa / ")).length,352);
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("216 records · 144 datagrams")));
    assert.equal(all(ids.note).filter(n=>n.href==="plug-observe.json.gz").length,18);
    assert.equal(all(ids.note).filter(n=>n.href==="plug-window.json.gz").length,3);
    assert.equal(all(ids.rows).filter(n=>n.tag==="small"&&n.textContent.startsWith("1e43e51 / ")).length,352);
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("21 Engine and 94 App")));
    assert.equal(all(ids.note).filter(n=>n.href==="plug-1e43e51.json").length,3);
    assert.equal(all(ids.rows).filter(n=>n.tag==="small"&&n.textContent.startsWith("472b188 / ")).length,352);
    assert.ok(all(ids.note).some(n=>String(n.textContent).startsWith("Outgoing Q-Block guard · PASS")));
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("20 Engine and 94 App")));
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("dc685f9")));
    assert.equal(all(ids.note).filter(n=>n.href==="plug-472b188.json").length,3);
    assert.equal(all(ids.rows).filter(n=>n.tag==="small"&&n.textContent.startsWith("dc685f9 / ")).length,352);
    const links=all(ids.note).filter(n=>n.tag==="a").map(n=>n.href);
    for(const file of ["plug-current.json","plug-archive-diagnostic.json","plug-dtls-recheck.json","candidate-host-1.json"]){
      assert.ok(links.includes(file));
    }
    assert.ok(all(ids.note).some(n=>n.tag==="summary" && n.textContent.includes("2 setup failures")));
    assert.ok(links.includes("block1-core-472b188.txt"));
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("block_sweep 12 / plugtest 8 / std_fixed_storage 2")));
    assert.equal(rows(),88);
    assert.equal(all(ids.rows).filter(n=>n.tag==="summary").length,352);
    ids.status.value="NOT APPLICABLE";filter("");assert.equal(rows(),7);
    ids.status.value="NOT TESTED";filter("");assert.equal(rows(),48);
    filter("TD_COAP_DTLS");assert.equal(rows(),6);
    ids.status.value="All";filter("TD_COAP_DTLS");assert.equal(rows(),7);
  }
  if(tab.textContent==="Existing jobs"){
    assert.equal(rows(),data.host_jobs.length+35);
    filter("Supplement");assert.equal(rows(),4);
    assert.equal(all(ids.rows).filter(n=>n.href==="host-windows-84c28d8.json").length,4);
    assert.equal(all(ids.rows).filter(n=>String(n.textContent).startsWith("SKIP · ")).length,24);
    assert.ok(all(ids.rows).some(n=>String(n.textContent).includes("POSIX process group")));
    filter("Candidate");assert.equal(rows(),30);
    filter("Earlier");assert.equal(rows(),data.host_jobs.length);
    filter("Candidate fixed");assert.equal(rows(),1);
    filter("Recheck esphome");assert.equal(rows(),1);
    assert.ok(all(ids.rows).find(x=>x.href==="esphome-recheck-1.json"));
  }
  if(tab.textContent==="Go Block2 loss"){
    assert.equal(rows(),10);
    filter("delivered");assert.equal(rows(),5);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL").length,5);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="16 / 17").length,5);
    filter("timeout");assert.equal(rows(),5);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="None in 12.5 s").length,5);
    filter("coaptic");assert.equal(rows(),2);
  }
  if(tab.textContent==="Go 3.9.2"){
    assert.equal(rows(),28);
    const evidence=()=>all(ids.rows).filter(v=>v.tag==="a");
    assert.equal(evidence().length,84);
    assert.ok(ids.intro.textContent.includes("5 native wire campaigns"));
    assert.ok(ids.rows.children.every(r=>r.children.length===9));
    filter("1efed8b");assert.equal(rows(),12);
    assert.equal(evidence().filter(n=>n.href==="plgd-meta.json.gz").length,12);
    filter("18909fa");assert.equal(rows(),12);
    assert.equal(evidence().filter(n=>n.href==="plgd-window.json.gz").length,12);
    assert.equal(all(ids.note).filter(n=>n.href==="plgd-ack.json").length,24);
    assert.equal(all(ids.note).filter(n=>n.href==="q64.json.gz").length,3);
    assert.equal(all(ids.note).filter(n=>n.href==="q64-get.json.gz").length,3);
    assert.equal(all(ids.note).filter(n=>n.textContent==="Empty ACK + 32 NON, 3 follow-up GETs").length,2);
    assert.equal(all(ids.note).filter(n=>n.textContent==="Piggyback + 31 CON, 31 client ACKs").length,1);
    assert.ok(all(ids.note).some(n=>n.tag==="summary"&&n.textContent.includes("32-block")&&
      n.textContent.includes("18909fa PASS")&&n.textContent.includes("libcoap 4.3.5 PASS")));
    filter("1e43e51");assert.equal(rows(),12);
    assert.equal(evidence().filter(n=>n.href==="plgd-q-receipt.json").length,12);
    filter("role fixture");assert.equal(rows(),6);
    assert.ok(evidence().every(a=>a.href==="plgd-roles.json"));
    filter("server");assert.equal(rows(),3);
    filter("186c4fd");assert.equal(rows(),6);
    filter("FAIL");assert.equal(rows(),2);
    assert.deepEqual(evidence().map(v=>v.href),Array(2).fill(["plgd-before.json","plgd-after.json","plgd-q-receipt.json","plgd-window.json.gz","plgd-meta.json.gz"]).flat());
    assert.equal(all(ids.rows).filter(n=>n.textContent==="FAIL / 13 datagrams").length,1);
    filter("Q-Block1");assert.equal(rows(),4);
    filter("Q-Block2");assert.equal(rows(),4);
    filter("package test");assert.equal(rows(),8);
    filter("OSCORE GET");assert.equal(rows(),6);
    filter("8613#section-7.4");assert.equal(rows(),6);
    filter("Python");assert.equal(rows(),2);
    filter("aiocoap");assert.equal(rows(),2);
    assert.deepEqual(evidence().map(v=>v.href),["plgd-python.json","plgd-python.json"]);
  }
  if(tab.textContent==="PUT retry"){
    assert.equal(rows(),20);
    for(const b of all(ids.rows).filter(n=>n.tag==="button")){
      b.onclick();
      assert.equal(all(ids.info).filter(n=>n.href==="block1-retry-1.json").length,1);
      ids.close.onclick();
    }
    filter("ordinary");assert.equal(rows(),10);
    filter("No intervening GET");assert.equal(rows(),10);
    filter("Empty ACK");assert.equal(rows(),2);
    filter("FAIL");assert.equal(rows(),8);
  }
  if(tab.textContent==="LAN"){
    assert.equal(rows(),7);
    filter("identity");assert.equal(rows(),1);
    filter("2000");assert.equal(rows(),3);
    filter("Coaptic");assert.equal(rows(),3);
    filter("separate-con");assert.equal(rows(),2);
  }
  if(tab.textContent==="Proxy monitoring"){
    assert.equal(rows(),6);
    filter("partial");assert.equal(rows(),3);
    filter("proxy C");assert.equal(rows(),2);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="4 / 40").length,4);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="6 / 7.135").length,1);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="468 / 3.185").length,1);
    assert.equal(all(ids.rows).filter(n=>n.textContent==="994 / 3.155").length,1);
  }
  if(tab.textContent==="Discovery"){
    assert.equal(rows(),5);
    const buttons=all(ids.rows).filter(e=>e.tag==="button");
    assert.equal(buttons.length,45);
    let allTrials=0,updated=0,original=0;
    for (const b of buttons) {
      b.onclick();
      assert.ok(ids.detail.open);
      const details=all(ids.info);
      const receipts=details.filter(n=>n.tag==="a"&&n.href.startsWith("discovery-"));
      const count=b.textContent.includes("(6)")?6:b.textContent.includes("(3)")?3:
          /^(filtered|ignored)/.test(b.textContent)?2:1;
      assert.equal(receipts.length,count);
      allTrials+=count;
      updated+=details.filter(n=>n.textContent.includes("query client build 20eb568")).length;
      original+=details.filter(n=>n.textContent.includes("Coaptic client build 1923996")).length;
      ids.close.onclick();
    }
    assert.deepEqual([allTrials,updated,original],[102,36,28]);
    filter("ignored");assert.equal(rows(),3);
    filter("filtered");assert.equal(rows(),2);
  }
  if(tab.textContent==="Block2 memory"){
    assert.equal(rows(),4);
    assert.equal(all(ids.rows).filter(e=>e.href==="body-layout-1.json").length,8);
    filter("candidate");assert.equal(rows(),2);
    filter("oscore");assert.equal(rows(),2);
    filter("25207ac");assert.equal(rows(),2);
  }
  if(tab.textContent==="Host samples"){
    assert.equal(rows(),42);
    filter("OSCORE BLOCK");assert.equal(rows(),2);
  }
  if(tab.textContent.startsWith("Block2 at ")){
    filter("3.6.0");assert.equal(rows(),1);
    const arm=data.timing[tab.textContent.includes("128")?0:1].totals["go-coap"];
    assert.equal(arm.useful,arm.counted+arm.prefix);
    assert.equal(arm.prefix,arm.complete===7?0:26);
    for(const value of [arm.label,arm.counted,arm.prefix]){
      assert.ok(all(ids.rows).some(n=>n.tag==="td" && String(n.textContent)===String(value)));
    }
    filter("3.9.2");assert.equal(rows(),0);
  }
  if (tab.textContent === "Server workloads") {
    assert.equal(all(ids.rows).filter(n=>n.tag==="summary" && n.textContent==="Unresolved (0/5)").length,80);
    filter("3.6.0");assert.equal(rows(),8);filter("");
    assert.equal(rows(), 40);
    assert.equal(all(ids.rows).filter(e => e.tag === "summary" && e.textContent.startsWith("Window ")).length, 200);
    filter("P-BLOCK2");
    assert.equal(rows(), 10);
  }
  if (tab.textContent === "EDHOC") {
    assert.equal(rows(), 160);
    for (const term of ["Candidate", "Earlier"]) {
      filter(term);
      assert.equal(rows(), 80);
      for (const n of all(ids.rows).filter(e => e.tag === "a")) {
        assert.equal(n.href, term === "Candidate" ? "edhoc-current.json" : "../results.json");
      }
    }
  }
  filter("zero-match-1234567890");
  assert.equal(rows(), 0);
}

// Exercise failed and incomplete windows independently of the sealed run.
const dual=data.two_clients;
const interrupted=dual.windows[0];
dual.windows[0]={server:interrupted.server,size:interrupted.size,arm:interrupted.arm,
  evidence:interrupted.evidence,interrupted:{error:"fixture"}};
const unfinished=dual.comparisons.find(c=>c.size===interrupted.size);
delete unfinished.totals[interrupted.server];
const survivors=dual.windows.filter(w=>w.server===interrupted.server&&w.size===interrupted.size&&!w.interrupted);
survivors[0].timing=false;
const partial={attempts:8,complete:7,passed:6,status:"FAIL",resolved:0,
  completed:44800,late:survivors.reduce((n,w)=>n+w.late,0),reasons:["fixture"]};
Object.assign(unfinished,{blocked:{[interrupted.server]:partial},rounds:[],direction:"Inconclusive",reasons:["interrupted attempt"]});
const otherWindow=dual.windows.find(w=>w.size!==interrupted.size);
otherWindow.timing=false;
for(const [id,e] of Object.entries(ids))ids[id]=node(e.tag);
ids.record.textContent=JSON.stringify(data);
vm.runInNewContext(script,{document:{getElementById:id=>ids[id],createElement:node}},{timeout:5000});
filter("");
assert.ok(all(ids.note).some(n=>n.textContent.includes("paired CPU inconclusive · interrupted")));
assert.ok(all(ids.note).some(n=>n.textContent.startsWith("61 complete benchmark cells · 2 incomplete · 12 untested.")));
filter("HOST-TWO-C1-200");assert.equal(rows(),4);
assert.equal(all(ids.rows).filter(n=>n.textContent==="Not tested").length,6);
assert.equal(all(ids.rows).filter(n=>n.href?.startsWith("two-native/")).length,32);
assert.ok(all(ids.rows).some(n=>n.textContent.includes("7/8 complete · 6 passed")));
assert.equal(all(ids.rows).filter(n=>n.textContent==="Timing FAIL").length,1);
filter("");
ids.sections.value="47";ids.sections.onchange();
filter("BLOCKED");assert.equal(rows(),1);
assert.equal(all(ids.rows).find(n=>n.href).href,interrupted.evidence);
filter("FAIL");assert.equal(rows(),4);
assert.ok(ids.rows.children.every(r=>r.children[4].textContent==="PASS"&&r.children[5].textContent==="FAIL"));
