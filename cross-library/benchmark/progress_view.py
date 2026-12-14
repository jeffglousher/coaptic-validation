"""A network-free, filterable readout of the same JSON used by the release audit."""
import json
import shutil
import subprocess


def render(doc):
    payload = json.dumps(doc, ensure_ascii=True, separators=(",",":")).replace("<", "\\u003c")
    if node := shutil.which("node"):
        script=PAGE.split("<script>",1)[1].split("</script>",1)[0]
        subprocess.run([node,"--check","-"], input=script.encode("utf8"), check=True, timeout=10)
    return PAGE.replace("{{RECORD}}", payload)


PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>CoAP · protocol and performance</title>
<style>
:root{color-scheme:light dark;--pass:#10735a;--fail:#b3382b;--part:#946114;--dim:#5a6671;--line:#c9d1d7}
@media(prefers-color-scheme:dark){:root{--pass:#6fdbbb;--fail:#ffa595;--part:#edc274;--dim:#a7b4be;--line:#465762}}
body{font:15px/1.5 system-ui;margin:2rem auto;max-width:94rem;padding:0 1rem}
h1,h2{line-height:1.2;margin:1.3em 0 .5em}p{max-width:92ch}nav button.preferred{order:-1}nav,#nav,.tools{display:flex;gap:.7em;flex-wrap:wrap;align-items:center}
button,input,select{background:Canvas;color:CanvasText;border:1px solid var(--line);font:inherit;padding:6px 12px;border-radius:6px}
.coverageTable{overflow-x:auto}.coverageTable td{text-align:right}.coverageTable th:not(:first-child){text-align:right}.coverageTable caption{text-align:left;margin-top:.4em}
button{cursor:pointer}button[aria-pressed=true]{background:CanvasText;color:Canvas}
table{border-collapse:collapse;width:100%;font-size:.94em;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid var(--line);padding:.58em;text-align:left;vertical-align:top}
thead th{position:sticky;top:0;background:Canvas;z-index:1}td button{padding:3px 6px;text-align:left;white-space:nowrap}
.pass{color:var(--pass)}.fail{color:var(--fail)}.partial{color:var(--part)}
.dim,small{color:var(--dim)}.wrap{overflow:auto;max-height:68vh;border-bottom:1px solid var(--line)}
summary{cursor:pointer}dialog{max-width:min(50rem,88vw);border:1px solid var(--line);border-radius:8px;overflow-wrap:anywhere}
dialog::backdrop{background:#0006}dialog button{float:right}code{font-size:13px}a{color:LinkText}
:root{--border:var(--line);--muted-foreground:var(--dim);--secondary:Canvas;--primary:CanvasText;--chart-1:var(--pass);--chart-3:var(--fail)}
.lead{display:grid;grid-template-columns:135px minmax(76px,1fr) 74px 76px 82px;align-items:center;gap:6px;padding:6px 0;border-bottom:1px solid var(--border);font-size:12px}
.lead>span:nth-child(n+3){text-align:right}
.lead:first-child{font-weight:600}
.lead .bar{display:flex;height:12px;border-radius:3px;overflow:hidden;background:var(--secondary)}
.lead .bar i{display:block}
.lead .bar i:nth-child(1){background:var(--chart-1)}
.lead .bar i:nth-child(2){background:var(--chart-3)}
.lead .bar i:nth-child(3){background:repeating-linear-gradient(-45deg,var(--muted-foreground) 0 1px,var(--secondary) 1px 4px)}
#blockBars .legend{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:8px 0;font-size:11px}
.legend b{display:inline-block;width:9px;height:9px;margin-right:4px}
.legend>span:last-child b{background:repeating-linear-gradient(-45deg,var(--muted-foreground) 0 1px,var(--secondary) 1px 4px)}
#blockBars .lead span:last-child{text-align:right}
.tools{margin-top:12px}
#blockBars .lead span{overflow-wrap:anywhere}
.lead .bar:focus{outline:2px solid var(--primary)}
#note details summary{margin:8px 0}
 @media(max-width:560px){.lead{grid-template-columns:minmax(92px,1fr) 54px 53px 64px;padding:5px 0;gap:3px;font-size:11px}
.lead .bar{grid-row:2;grid-column:1/5;height:7px;margin:3px 0}
.lead:first-child span:nth-child(2){display:none}
.legend{gap:6px!important}
.lead>span:nth-child(3){grid-column:2}
.lead>span:nth-child(4){grid-column:3}
.lead>span:nth-child(5){grid-column:4}
.lead>span{grid-row:1}
}
#blockBars{margin:1em 0}
#blockBars .barRow{display:grid;grid-template-columns:minmax(10em,17em) minmax(4em,1fr) 6em;align-items:center;gap:.75em;padding:.2em 0}
#blockBars .barRow small{color:inherit;font-variant-numeric:tabular-nums;text-align:right}
#blockBars .barRow span:last-child{text-align:right}
#blockBars meter{width:100%;height:1.1em}#blockBars summary{font-weight:600}
@media(max-width:500px){#blockBars .barRow{font-size:.86em;grid-template-columns:9em 1fr 5em;gap:.35em}}
#nav{gap:.4rem}#sections{max-width:75vw}#rows th[scope=row]{position:sticky;left:0;background:Canvas;min-width:8rem}#head th:first-child{left:0;z-index:2}
#rows th[scope=row]~td{min-width:6.4rem}#rows th[scope=row]~td button{white-space:normal}
.relativeBar{max-width:9em;background:color-mix(in srgb,CanvasText 10%,Canvas);margin:5px 0}.relativeBar i{display:block;height:6px;background:#5786bf}
#rows small{display:block}#count{font-weight:600}article{border-top:1px solid var(--line);padding:.6em 0}article p{margin:.3em 0}
</style>
<h1>CoAP validation</h1>
<p id="state"></p>
<nav aria-label="Comparison views"><label>All views <select id="sections"></select></label><div id="nav"></div></nav>
<h2 id="title"></h2><p id="intro"></p>
<div class="tools"><label>Find <input type="search" id="query" placeholder="Case, role or stack"></label>
<label id="paceLabel" hidden>Coaptic revision <select id="paceRun"></select></label><label id="statusLabel"><span id="statusTitle">Result</span> <select id="status"></select></label><label id="costLabel">Five-server timing <select id="cost"></select></label><span id="archived" hidden><label>Driver <select id="driver"></select></label> <label>Measure <select id="metric"></select></label></span><label id="measureLabel">Benchmark <select id="measure"></select></label><span id="count" aria-live="polite"></span></div>
<div id="note"></div><section id="blockBars" aria-label="Blockwise comparisons" hidden></section><div class="wrap"><table><thead id="head"></thead><tbody id="rows"></tbody></table></div>
<p><a href="progress.json">Full record</a> · <a href="PROGRESS.md">Trial details</a> ·
<a href="SAME-BUILDS.md">Same builds</a> · <a href="CURRENT-BLOCK2.md">Current Block2</a> · <a href="SUSTAINED.md">Sustained Block2</a> · <a href="SERVERS.md">Server workload tables</a> · <a href="TIMING.md">Block2 rotations</a> · <a href="../comparison.html">Earlier benchmarks and capability sources</a> ·
<a href="../../../BATCH.md">Procedure and limits</a> · <a href="../release-gaps.md">Original gaps</a></p>
<dialog id="detail"><button id="close">Close</button><div id="info"></div></dialog>
<script id="record" type="application/json">{{RECORD}}</script>
<script>
"use strict";
const by=id=>document.getElementById(id), data=JSON.parse(by("record").textContent);
function el(parent,tag,text,cls=""){let e=document.createElement(tag);e.textContent=text;e.className=cls;parent.append(e);return e}
function link(parent,href){const a=el(parent,"a",href.split("#")[0]);a.href=href.split("#")[0];if(href.includes("#"))el(parent,"code"," #"+href.split("#")[1])}
function style(s){return ["PASS","FAIL","PARTIAL"].includes(s)?s.toLowerCase():"dim"}
function header(cells){const tr=el(by("head"),"tr","");cells.forEach(x=>el(tr,"th",x).setAttribute("scope","col"))}
// Link workloads at the tested role. This is a navigation aid, never a
// join of the protocol and performance verdicts or their source revisions.
function fieldLink(actor){
 const campaign=data.meta_field,r=campaign.results.find(s=>s.actor===actor);
 const ms=v=>(v/1e6).toFixed(3);
 return {name:"Block1 · 97 pairs/s",core:campaign.core,suite:campaign.suite,file:campaign.evidence,
  cost:ms(r.p99[0])+" ms pair p99 · "+r.timing+" timed",
  note:r.confirmed+" confirmed writes · "+r.misses+"/"+r.groups+" late pairs · "+r.late_start+" already late at first send. Atomic "+r.atomic+" · "+r.m_clear+" Continue replies with M clear. Scheduled through counter verification. Ten windows ["+r.p99.slice(1).map(ms).join(", ")+"] ms.",
  raw:"Server / driver CPU · "+r.server.cpu_us[0].toFixed(2)+" / "+r.driver.cpu_us[0].toFixed(2)+" µs per PUT, raw medians. "+(r.eligible?"":"Ineligible for ranking. ")+"See Five-server PUTs."};
}
function related(r){
 if(!r.scheduled||r.role!=="server")return [];
 const m=data.servers,links=[];
 for(const w of m.rows){
  if(w.actor!==r.actor||w.case!==r.case)continue;
  const v=w.values,ms=value=>(value/1000).toFixed(3);
  links.push({name:w.name,core:m.core,suite:m.suite,
   cost:ms(v.scheduled[0])+" ms p99",file:m.source,
   note:w.sockets+" socket(s) · "+w.groups_hz+" groups/s · "+v.n[0]+" verified · "+v.misses[0]+" late. Median scheduled p99 across five windows ["+ms(v.scheduled[1])+", "+ms(v.scheduled[2])+"] ms. "+w.limits,
   raw:"Server / driver CPU · "+v.server_cpu[0].toFixed(2)+" / "+v.driver_cpu[0].toFixed(2)+" µs per completion, raw medians. Server private "+v.private[0].toFixed(2)+" MiB. See Server workloads."});
 }
 if(r.case==="P-BLOCK1"){
  links.push(fieldLink(r.actor));
  const a=data.uploads.runs.find(x=>x.name==="recovered");
  const w=a.summary.find(x=>x.actor===r.actor);
  const ms=value=>(value/1e6).toFixed(3);
  links.push({name:"Block1 · "+w.label,core:a.core,suite:a.suite,
   cost:ms(w.p99_ns)+" ms group p99 · "+w.status+" atomic",file:a.evidence,
   note:w.confirmed+" confirmed writes · "+w.atomic+" atomic · "+w.missed+" late groups. Overall p99 across "+w.groups+" groups includes the counter GET. Window p99 range ["+w.p99_range_ns.map(ms).join(", ")+"] ms.",
   raw:"Server / driver CPU · "+w.cpu.server.us_per_effect+" / "+w.cpu.driver.us_per_effect+" µs per confirmed write. Zero server CPU in "+w.cpu.server.zero+" windows. See Paired Block1."});
 }
 return links;
}
function profileLink(parent,row,c){
 const box=el(parent,"details","");
 const build=row.actor==="coaptic"?c.core.slice(0,7):data.versions[row.actor];
 el(box,"summary",c.name+" · "+build+" · "+c.cost);
 el(box,"p",c.note);
 el(box,"p",c.raw+" CPU unresolved.");
 el(box,"small","Validation "+c.suite+(row.actor==="coaptic"?" · Coaptic "+c.core:""));
 link(box,c.file);
}
function sourceClaim(box,r){
 const refs=Array.isArray(r.rfc)?r.rfc:[r.rfc||""];
 for(const standard of new Set(refs.map(ref=>ref.split("#")[0]))){
 if(!/^[0-9]+$/.test(standard))continue;
 const key="RFC "+standard;
 for(const actor of [r.actor,r.server].filter(Boolean)){
  const claim=data.claims[actor]?.coverage[key];
  const c=el(box,"details","");
  el(c,"summary",actor+" · "+key+" catalog · "+(claim?.state||"no sourced entry"));
  el(c,"p","Catalog scope only. A published statement or its absence cannot determine this trial.");
  if(claim){el(c,"p",claim.note);el(c,"code",claim.source)}
 }
}
}
function detail(r){
 const box=by("info");box.replaceChildren();
 el(box,"h2",r.case+" · "+r.role);el(box,"b",r.actor+(r.server?" → "+r.server:""));
 el(box,"p",r.requirement);el(box,"small",r.obligation+" · "+(r.rfc||"Resource policy"));
 sourceClaim(box,r);
 for(const t of r.trials){
  const a=el(box,"article","");el(a,"b",t.status+" · "+t.profile,style(t.status));
  el(a,"p",t.reason);if(t.loss_injected)el(a,"p","Drop injected · "+t.loss_injected);
  let rev=t.suite||data.archive_suite,core=t.coaptic_core;
  const file=data.files[t.evidence.split("#")[0]];
  if(t.adapter_suite)el(a,"p","Upload adapters "+t.adapter_suite,"dim");
  if(file?.original_suite){
   el(a,"p","Original adapters "+file.original_suite,"dim");
   if(r.role==="pair"&&file.query_clients?.includes(r.actor))
    el(a,"p",r.actor+" query client build "+file.query_suite,"dim");
   if(r.actor==="coaptic"&&r.role==="pair")el(a,"p","Coaptic client build "+file.client_suite,"dim");
  }
  if(t.profile==="Common archive" && [r.actor,r.server].includes("coaptic"))core=data.archive_core;
  el(a,"p","Validation "+rev+(core?" · Coaptic "+core:""),"dim");link(a,t.evidence);
  if(t.observations){el(a,"p","Samples");link(a,t.observations)}
 }
 if(["S-EDHOC","S-EDHOC-COAP"].includes(r.case)&&r.role==="pair"){
  const direct=data.direct.rows.filter(x=>x.release_pair[0]===r.actor&&x.release_pair[1]===r.server);
  if(direct.length){
   el(box,"h3","Direct EDHOC · different coap-rs build");
   el(box,"small","Optional features enabled. Mapping only. No application or export credit. Original grade unchanged.");
   for(const s of direct){
    el(box,"p",s.attempt+" · "+s.status+" · "+s.reason);
    link(box,s.evidence)
   }
  }
 }
 const matches=data.servers.rows.filter(x=>r.role==="server"&&x.actor===r.actor&&x.case===r.case);
 if(matches.length){
  el(box,"h3","Earlier server benchmarks");
  for(const row of matches){
   const v=row.values;el(box,"p",row.name+" / "+v.n[0]+" verified / "+v.misses[0]+" late / scheduled p99 median "+(v.scheduled[0]/1000).toFixed(3)+" ms");
  }
  el(box,"small","Unprotected, Coaptic "+data.servers.core.slice(0,9)+". See Server workloads for all rotations and CPU limits.")
 }
 if(r.case==="P-BLOCK1"&&r.role==="server"){
  el(box,"h3","Separate timing campaigns");
  for(const series of related(r))profileLink(box,r,series);
 }
 if(r.case==="P-BLOCK2" && r.role==="server"){
  for(const [title,campaign] of [["Current Block2",data.current_blocks],["Sustained Block2",data.sustained]]){
  const s=campaign.rows.find(a=>a.actor===r.actor);
  el(box,"h3",title+" · two clients");
  el(box,"p",s.label+" / "+s.complete+" of 6 windows / "+s.late+" late of "+s.verified+" timed / "+s.partial_prefix+" prefix ("+s.prefix_late+" late) / "+s.at_floor+" windows at the CPU floor.");
  el(box,"small","Open "+title+" for the matched rounds, source revisions and limits.");
  }
 }
 by("detail").showModal()
}
by("close").onclick=()=>by("detail").close();
const peers=Object.keys(data.versions);
const pages=["Release","Additional checks","Block2 at 128 Hz","Block2 at 127 Hz","Plugtest","Existing jobs","Capabilities","EDHOC","Memory","LAN","Gaps","Server workloads","Client endurance","Capacity","Sustained Block2","Provider tests","Protected peers","OSCORE CPU","Q-Block servers","Host samples","Block2 memory","Discovery","Proxy monitoring","PUT retry","Go 3.9.2","Go Block2 loss","Current Block2","Profile history","October benchmarks","Fixed profiles","Table memory","October 23","Common rerun","Same builds","Paired Block1","Block1 reuse","Go versions","CPU calibration","Upload depth","Long CPU","Direct EDHOC","First protected PUT","Compare libraries","Upload identity","Upload order","Five-server PUTs","Capacity reuse","Two clients","Shared GETs"];
const metrics={"Completions/s":["rate",1,1],"Completed / planned":["done",1,0],"p50 ms":["p50",1e6,3],"p99 ms":["p99",1e6,3],"Raw server tree CPU ms":["cpu_ms",1,2],"Final private KiB":["private",1024,0]};
for(const s of Object.keys(metrics))el(by("metric"),"option",s);
for(const s of ["All drivers",...Object.values(data.benchmark_archive.strata)])el(by("driver"),"option",s);
by("metric").onchange=draw;by("driver").onchange=draw;
for(const v of ["All cases","With timing","No timing link"])el(by("cost"),"option",v);
by("cost").onchange=draw;
for(const r of [data.repeat,data.pace])el(by("paceRun"),"option",r.core.slice(0,7));
by("paceRun").onchange=draw;
let page=42;
for(const [i,name] of pages.entries()){
 const option=el(by("sections"),"option",name);option.value=i;
 const b=el(by("nav"),"button",name);
 if(name==="Compare libraries")b.className="preferred";
 b.hidden=![0,4,6,10,17,24,33,34,38,39,42,43,44,45,46].includes(i);
 b.onclick=()=>{page=i;by("sections").value=i;by("cost").value="All cases";by("query").value="";by("status").value="All";draw()}
}
by("sections").value=page;
by("sections").onchange=()=>by("nav").children[Number(by("sections").value)].click();
for(const s of ["All","PASS","FAIL","PARTIAL","NOT TESTED","NOT APPLICABLE","NOT IMPLEMENTED","BLOCKED"])el(by("status"),"option",s);
by("state").textContent="Suite "+data.readiness+" · Coaptic qualification "+data.qualification+
 ". Observations span multiple source revisions. Open a cell for its evidence and limits.";
function timingBars(run){
 const box=by("blockBars");
 const option=el(box,"details","");
 option.open=true;
 el(option,"summary","Worst time to confirm an upload group · "+run.core.slice(0,7));
 el(option,"p","Each row shows the slowest of 80 groups, including the counter read. A group contains one or two uploads. The common deadline is 125 ms. CoAP correctness is graded separately.","dim");
 const maximum=Math.max(...run.summary.map(row=>row.p99_ns));
 for(const row of run.summary){
  const one=el(option,"div","","barRow");
  el(one,"span",row.label);
  const meter=el(one,"meter","");
  meter.min=0;meter.max=maximum;meter.value=row.p99_ns;
  meter.setAttribute("aria-label",row.label+" maximum group latency");
  const value=(row.p99_ns/1e6).toFixed(3)+" ms";
  meter.setAttribute("aria-valuetext",value);
  el(one,"small",value);
 }
}
// Join by directed role, never by a substring of a display label. Each
// column is a separate source and never contributes to a scheduled grade.
function goCampaigns(){
 const g=data.plgd,extra=[data.plgd_receipt,data.plgd_window,data.plgd_meta];
 return {...g,runs:[...g.runs,...extra],rows:g.rows.map(r=>{
  const observations=extra.flatMap(run=>run.rows.filter(x=>x.id===r.id));
  return {...r,results:[...r.results,...observations]};
 })};
}
function versionRows(){
 const g=goCampaigns(),go="plgd-"+g.policy.version;
 const cases={"S-OSCORE-INTEROP":"OSCORE","S-OSCORE-KAT":"C.1","P-QBLOCK":"Q-Block"};
 const rows=[];
 for(const r of data.rows){
  if(!r.scheduled||!Object.hasOwn(cases,r.case))continue;
  const row={r,topic:cases[r.case],who:r.role==="pair"?r.actor+" → "+r.server:r.actor+" "+r.role,native:[],other:[]};
  rows.push(row);
  const hasGo=[r.actor,r.server].includes("go-coap");
  if(!hasGo)continue;
  const mapped=(s,alias)=>s==="go-coap"?alias:s;
  const direction=alias=>mapped(r.actor,alias)+"->"+mapped(r.server,alias);
  function trials(id){
   const t=g.rows.find(x=>x.id===id);
   if(t){
    for(const run of g.runs){
     const v=t.results.find(a=>a.evidence.startsWith(run.evidence+"#"));
     if(!v)continue;
     const both=id.split("/")[0].split("->").includes("coaptic");
     row.native.push({...v,label:t.label,core:both?run.core:null,suite:run.suite});
    }
   }
  }
  if(r.case==="P-QBLOCK"){
   for(const peer of ["coaptic","libcoap"]){
    const key=r.role==="client"?go+"->"+peer:peer+"->"+go;
    for(const flow of ["upload","large"]){
     const start=row.native.length;
     trials(key+"/"+flow);
     for(const a of row.native.slice(start))a.label=peer+" · "+a.label;
    }
   }
  }else if(r.case==="S-OSCORE-INTEROP"){
   const id=direction(go)+"/oscore";
   trials(id);
   const v=data.plgd_python.rows.find(x=>x.id===id);
   if(v)row.native.push({...v,label:"OSCORE GET, PUT, GET",suite:data.plgd_python.suite});
   const a=data.security_peers.rows.find(x=>x.id==="AQ/"+r.case+"/"+direction("aq-oscore"));
   if(a)row.other.push({...a,label:"Aquilliam + codec",core:[r.actor,r.server].includes("coaptic")?a.core:null});
  }else{
   if(r.role==="client")trials("plgd/oscore/TestRFC8613AppendixC1DerivationWithMasterSalt");
   const section=r.role==="client"?"C.1.1":"C.1.2";
   const v=data.plgd_roles.rows.find(x=>x.rfc==="8613#appendix-"+section && x.role===r.role);
   if(v)row.native.push(v);
   const a=data.providers.find(x=>x.id==="oscore/TestKeyDerivationVectors/"+section);
   if(a)row.other.push({...a,label:a.provider+" "+a.version,actual:a.id});
  }
 }
 return rows;
}
function revisionCell(tr,arr){
 const cell=el(tr,"td",arr.length?"":"—");
 for(const a of arr){
  const d=el(cell,"details","");
  const tag=a.core?" · "+a.core.slice(0,7):" · suite "+a.suite.slice(0,7);
  el(d,"summary",a.status+" · "+a.label+tag,style(a.status));
  el(d,"p",a.actual);el(d,"p","Validation "+a.suite+(a.core?" · Coaptic "+a.core:""),"dim");
  if(a.limits)el(d,"p",a.limits);
  link(d,a.evidence);
 }
}
const compareMeasures=["scheduled","p99","jitter","misses","hz","server_cpu","driver_cpu","private","rss","n","idle"];
for(const key of compareMeasures){
 const label={jitter:"Jitter · see row for timing origin",p99:"Service or first send to counter p99 · µs",
  misses:"Late finishes or pairs"}[key]||data.servers.metrics[key];
 const option=el(by("measure"),"option",label);option.value=key;
}
by("measure").value="scheduled";
by("measure").onchange=draw;

function queryMode(r){
 if(!["P-DISCOVERY-FILTER","I-DISCOVERY-QUERY"].includes(r.case))return "";
 const modes=new Set(r.trials.map(t=>t.mode||"unresolved"));
 return " ("+[...modes].join(", ")+")";
}
function matchAssignment(r,query,match,text){
 if(peers.includes(query))return r.actor===query||r.server===query;
 if(["client","server","pair"].includes(query))return r.role===query;
 if(["pass","fail","partial","not tested","not implemented","blocked","not applicable"].includes(query))
  return (r.status||r.timed||"").toLowerCase()===query;
 if(query==="filtered"||query==="ignored")return queryMode(r)===" ("+query+")";
 return match(text);
}
// Each estimate keeps its own workload, event boundary, revision and denominator.
// A paired PUT deadline applies to a group, even when both writes were verified.
function putCells(key){
 const m=data.meta_field;
 const names={scheduled:"Scheduled pair p99 · µs",p99:"First send to counter p99 · µs",
  jitter:"Scheduled pair p99 minus median · µs",misses:"Late pairs / 5,120",
  hz:"Confirmed PUTs / s",n:"Confirmed PUTs",server_cpu:"Server CPU µs / PUT",
  driver_cpu:"Driver CPU µs / PUT"};
 return peers.map(actor=>{
  const w=m.results.find(s=>s.actor===actor), c=fieldLink(actor);
  const samples=m.windows.filter(s=>s.actor===actor&&s.arm!=="pilot");
  const mib=1024*1024;
  const values={scheduled:w.p99.map(t=>t/1000),p99:w.sent_p99.map(t=>t/1000),
   jitter:w.jitter.map(t=>t/1000),misses:[w.misses],n:[w.confirmed],hz:w.per_s,
   server_cpu:w.server.cpu_us,driver_cpu:w.driver.cpu_us,
   private:w.server.private.map(t=>t/mib),rss:w.server.peak.map(t=>t/mib),
   idle:w.server.idle.map(t=>t*1000),ticks:{server_cpu:samples.map(s=>s.server.ticks),
   driver_cpu:samples.map(s=>s.driver.ticks),
   idle:samples.map(s=>Math.floor(s.server.idle_ns/m.policy.quantum_ns))}};
  return {name:"Block1 · 97 pairs/s",profile:m.policy.id,case:m.policy.case,actor,role:"server",
   core:m.core,suite:m.suite,label:names[key]||data.servers.metrics[key],values,
   limits:c.note+" "+c.raw,measured:samples,timed:w.timing,atomic:w.atomic};
 });
}
// Only the two verified separate-CON servers are measured. An unassigned
// cell is not a zero, a failed operation, or a statement about support.
function protectedRows(key){
 const m=data.protected_cpu.campaigns.find(c=>c.name==="metadata-1cb9dfc");
 const labels={scheduled:"Scheduled GET p99 · µs",p99:"Service GET p99 · µs",
  jitter:"Scheduled GET p99 minus median · µs",misses:"Late GETs / 51,200",
  hz:"Verified GETs / s",n:"Verified GETs",server_cpu:"Server CPU µs / GET",
  driver_cpu:"Native Coaptic client CPU µs / GET",private:"Server private after · MiB",
  rss:"Server peak working set · MiB",idle:"Idle server CPU · ms/s"};
 const scale=(values,k)=>values.map(v=>v/k);
 return m.comparisons.map(c=>peers.map(actor=>{
  const kind=actor==="coaptic"?"coaptic-async":actor,t=c.totals[kind];
  if(!t)return null;
  const samples=m.windows.filter(w=>w.kind===kind&&w.size===c.size);
  const idle=samples.map(w=>w.server.idle_cpu_ns*1000/w.idle_ns).sort((a,b)=>a-b);
  if(idle.length!==8)throw Error("Incomplete matched OSCORE samples");
  const values={scheduled:scale(t.scheduled_p99_ns,1000),p99:scale(t.service_p99_ns,1000),
   jitter:scale(t.scheduled_jitter_ns,1000),misses:[t.scheduled_misses],n:[t.completed],
   hz:t.useful_per_second,server_cpu:scale(t.server_cpu_ns_per_completion,1000),
   driver_cpu:scale(t.client_cpu_ns_per_completion,1000),
   private:scale(t.server_private_after,2**20),rss:scale(t.server_peak_wset,2**20),
   idle:[(idle[3]+idle[4])/2,idle[0],idle[7]],
   ticks:{server_cpu:samples.map(w=>w.server.ticks),driver_cpu:samples.map(w=>w.client.ticks),
    idle:samples.map(w=>Math.floor(w.server.idle_cpu_ns/m.policy.tick_ns))}};
  return {actor,role:"server",name:"OSCORE · "+c.size+" B",profile:m.policy.case,
   case:"Established CON GET",core:m.observed_core,suite:m.suite,values,label:labels[key],
   build:m.build,floor:m.policy.min_ticks,measured:samples,timed:t.timing===8?"PASS":"FAIL",
   assessment:"Timing "+t.timing+"/8",cpu:"Coaptic CPU "+c.direction.toLowerCase(),
   limits:t.completed+" verified GETs · "+t.scheduled_misses+" late · "+t.resolved+
    "/8 at both CPU floors. Coaptic minus C server CPU comparison · "+c.direction+
    ". "+c.reasons.join(", ")+". "+m.policy.limits};
 }));
}
function dualRows(key,m){
 const five=m===data.five_native;
 const labels={scheduled:"Worse client scheduled GET p99 · µs",p99:"Worse client service GET p99 · µs",
  jitter:"Worse client scheduled p99 minus median · µs",misses:"Late GETs / verified",
  hz:"Verified GETs / s",n:"Verified GETs",server_cpu:"Server CPU µs / GET",
  driver_cpu:"Combined Coaptic client CPU µs / GET",private:"Server private after · MiB",
  rss:"Server peak working set · MiB",idle:"Idle server CPU · ms/s"};
 return m.comparisons.map(c=>peers.map(actor=>{
  const kind=actor==="coaptic"?"coaptic-async":actor,t=c.totals[kind];
  const samples=m.windows.filter(w=>w.server===kind&&w.size===c.size);
  if(c.blocked?.[kind]){
   const b=c.blocked[kind];
   return {actor,name:(five?"Shared GET · ":"Two clients · ")+c.size+" B",profile:m.policy.case,case:"Unprotected CON GET",
    core:m.core,suite:m.suite,build:m.build,measured:samples,version:five?m.policy.versions[kind]:"",
    timed:b.status,label:labels[key],partial:b,limits:b.reasons.join(", ")};
  }
  if(!t)return null;
  if(samples.length!==8)throw Error("Incomplete two-client samples");
  const band=fn=>{
   const v=samples.map(fn).sort((a,b)=>a-b);
   return [(v[3]+v[4])/2,v[0],v[7]];
  };
  const us=values=>values.map(v=>v/1000);
  const values={scheduled:us(t.scheduled_p99_ns),p99:us(t.service_p99_ns),jitter:us(t.jitter_ns),
   misses:[t.late],n:[t.completed],hz:t.useful_hz,server_cpu:us(t.costs.server.cpu_ns_per_completion),
   driver_cpu:us(band(w=>(w.costs.left.cpu_ns+w.costs.right.cpu_ns)/w.completed)),
   private:band(w=>w.costs.server.private_after/2**20),rss:band(w=>w.costs.server.peak_wset/2**20),
   idle:band(w=>w.costs.server.idle_cpu_ns*1000/w.idle_ns),
   ticks:{server_cpu:samples.map(w=>w.costs.server.ticks),
    driver_cpu:samples.map(w=>Math.min(w.costs.left.ticks,w.costs.right.ticks)),
    idle:samples.map(w=>Math.floor(w.costs.server.idle_cpu_ns/m.policy.tick_ns))}};
  const contrast=five?c.pairs[kind]:c;
  const cpu=contrast?"Coaptic CPU "+contrast.direction.toLowerCase():"See paired CPU checks";
  const reason=contrast?contrast.reasons.join(", "):"Four independent comparisons";
  return {actor,name:(five?"Shared GET · ":"Two clients · ")+c.size+" B",profile:m.policy.case,
   case:"Unprotected CON GET",version:five?m.policy.versions[kind]:"",
   core:m.core,suite:m.suite,values,label:labels[key],build:m.build,floor:m.policy.min_cpu_ticks,
   measured:samples,timed:t.timing===8?"PASS":"FAIL",
   assessment:"Timing "+t.timing+"/8",cpu,
   limits:t.completed+" verified GETs · "+t.late+" late · "+t.resolved+"/8 at all three CPU floors. "+
    "Client ticks are the lower count for each window. "+reason+". "+m.policy.limits};
 }));
}
function coverageByRole(note,benchmarks){
 const panel=el(note,"details","");
 el(panel,"summary","Coverage by library and role");
 const observations=benchmarks.flat().filter(Boolean);
 const complete=observations.filter(r=>!r.partial).length;
 const slots=benchmarks.length*peers.length;
 el(panel,"p",complete+" complete benchmark cells · "+(observations.length-complete)+" incomplete · "+(slots-observations.length)+" untested. Each row and library counts once. Repeated cohorts remain separate. An incomplete run can still contain observed failures.");
 const controls=el(panel,"div","","tools"),label=el(controls,"label","Protocol cases ");
 const choice=el(label,"select","");
 for(const scope of ["Original","Additional"])for(const role of ["all roles","client","server","directed pairs"]){
  const option=el(choice,"option",scope+" · "+role);
  option.value=option.textContent;
 }
 const wrap=el(panel,"div","","coverageTable");
 const table=el(wrap,"table",""),caption=el(table,"caption","");
 const head=el(el(table,"thead",""),"tr","");
 for(const title of ["Verdict",...peers])el(head,"th",title).setAttribute("scope","col");
 const body=el(table,"tbody","");
 choice.onchange=()=>{
  const [scope,role]=choice.value.split(" · ");
  const selected=data.rows.filter(r=>r.scheduled===(scope==="Original")&&
   (role==="all roles"||r.role===(role==="directed pairs"?"pair":role)));
  caption.textContent=choice.value+" · "+selected.length+" protocol cases";
  body.replaceChildren();
  for(const status of ["PASS","FAIL","PARTIAL","NOT IMPLEMENTED","NOT TESTED","BLOCKED","Total"]){
   const cells=status==="Total"?selected:selected.filter(r=>r.status===status);
   if(!cells.length&&status==="BLOCKED")continue;
   const tr=el(body,"tr","");
   el(tr,"th",status).setAttribute("scope","row");
   for(const actor of peers)el(tr,"td",String(cells.filter(r=>r.actor===actor).length));
  }
 };
 choice.onchange();
 el(panel,"p","Directed pairs count under the initiating client. Client and server counts are standalone cases. Totals span revisions. Additional obligations vary by library. Use the full table to inspect each result.");
}
function compareLibraries(match,f){
 const bench=data.servers,key=by("measure").value,label=bench.metrics[key];
 const decimal=v=>v.toLocaleString("en-US",{maximumFractionDigits:3});
 const query=by("query").value.trim().toLowerCase();
 const uploads=putCells(key),native=[...dualRows(key,data.five_native),...protectedRows(key),...dualRows(key,data.two_clients)];
 const includeBenchmark=r=>Boolean(r)&&matchAssignment({...r,role:"server"},query,match,
  [r.actor,r.name,r.profile,r.case,r.limits,r.core||bench.core,"benchmark",
   r.build?"timed "+r.timed:r.measured?"Atomic "+r.atomic+" · timed "+r.timed:""].join(" "));
 const showBench=f==="All"&&(bench.rows.some(includeBenchmark)||uploads.some(includeBenchmark)||native.some(rows=>rows.some(includeBenchmark)));
 const main="Open a verdict for its requirement, sources and evidence. For pairs, the column is the client and the row names the server. Protocol grades span revisions. A dash means no assigned cell. A dot means filtered out.";
 by("intro").textContent=showBench?"Windows loopback · two clients and established OSCORE 1cb9dfc, unprotected Block1 "+data.meta_field.core.slice(0,7)+" and earlier workloads "+bench.core.slice(0,7)+". Compare across each row. Each row names its timing unit. Benchmark columns identify servers. The two-client and OSCORE runs use native Coaptic clients. Other trials include Python verification and group waits. Process memory includes runtime. Different service guarantees prevent ranking.":main;
 by("note").textContent=(showBench?"Block1 shows the latest matched five-server run. See Five-server PUTs for the earlier run. Ten measured windows per server, two PUTs per pair, no warm-up. Shared GET measures two clients on each of five servers. Two clients is the earlier Coaptic and C run. OSCORE uses a single client. These runs plan eight 16 s windows per server. Keep the runs separate. Earlier unprotected rows have five windows of one second each after warm-up. Counts are totals. Other values show median [min, max]. Any window below "+bench.minimum_ticks+" CPU ticks leaves CPU unresolved. "+main+" ":"")+"Only filtered discovery replies demonstrate filter support. ";
 for(const c of data.five_native.comparisons)for(const server of Object.keys(c.blocked))
  el(by("note"),"p","Shared GET · "+c.size+" B · "+server+" · timing "+c.blocked[server].status+
   " on "+c.blocked[server].complete+" completed windows. A separate attempt was blocked. CPU inconclusive. See Shared GETs.");
 for(const c of data.two_clients.comparisons)if(!c.rounds.length)
  el(by("note"),"p","Two clients · "+c.size+" B · paired CPU inconclusive · interrupted. See Two clients for each server result.");
 const help=el(by("note"),"details","");
 el(help,"summary","How to compare these results");
 if(f==="All"&&!query){
  const latest=el(by("note"),"button","Paired Block1 · five servers at "+data.meta_field.core.slice(0,7));
  latest.onclick=()=>by("nav").children[45].click();
  const protectedTab=el(by("note"),"button","OSCORE · native client and two servers");
  const shared=el(by("note"),"button","Shared GETs · five servers");
  shared.onclick=()=>by("nav").children[48].click();
  const dualTab=el(by("note"),"button","Two clients · earlier run");
  dualTab.onclick=()=>by("nav").children[47].click();
  protectedTab.onclick=()=>by("nav").children[17].click();
 }
 el(help,"p","Each small bar uses the largest median in that workload as its scale, including hidden values. CPU is unranked. Driver CPU includes verification. Private memory overlaps peak working set. See Server workloads and Five-server PUTs for samples. Zero idle CPU may reflect timer granularity.");
 el(help,"p","The Block1 pair is timed through its counter check. First send to counter excludes earlier backlog. Scheduled jitter includes backlog. Late pairs and Continue replies with M clear disqualify a server for this workload.");
 el(help,"p","Result filters show protocol cells only. Search a stack for its roles as a client or a server. Additional checks stay separate from scheduled obligations. See Go versions for the 3.9.2 supplement.");
 el(help,"h3","Block1 · "+data.meta_field.core.slice(0,7));
 for(const field of ["applicability","procedure","acceptance","limits"])el(help,"p",data.meta_field.policy[field]);
 el(help,"small","Validation "+data.meta_field.suite+" · Coaptic "+data.meta_field.core);
 link(help,data.meta_field.evidence);
 el(help,"h3","Shared GETs · five servers");
 for(const field of ["scope","procedure","timing","cpu","limits"])el(help,"p",data.five_native.policy[field]);
 link(help,"FIVE-NATIVE.md");
 el(help,"p","A separate single-client diagnostic compares server paths at 64 B.");
 link(help,"NATIVE-PATH.md");link(help,"NATIVE-RATE.md");
 const dual=data.two_clients;
 el(help,"h3","Two clients · "+dual.core.slice(0,7));
 for(const field of ["scope","procedure","timing","cpu","limits"])el(help,"p",dual.policy[field]);
 link(help,"TWO-PEER.md");
 const oscore=data.protected_cpu.campaigns.find(c=>c.name==="metadata-1cb9dfc");
 el(help,"h3","Established OSCORE · 1cb9dfc");
 for(const field of ["profile","expected","eligible","decision","limits"])el(help,"p",oscore.policy[field]);
 el(help,"small","Native build "+oscore.build.sources.suite.commit+" · capture "+oscore.suite);
 link(help,oscore.manifest);
 el(help,"h3","Earlier workloads · "+bench.core.slice(0,7));
 for(const field of ["transport","procedure","expected","limits"])el(help,"p",bench.policy[field]);
 el(help,"small","Validation "+bench.suite+" · Coaptic "+bench.core);
 link(help,bench.source);
 header(["Workload or case",...peers.map(k=>k+" · protocol "+data.versions[k])]);
 const groups=new Map();
 for(const cell of data.rows){
  const name=[cell.scheduled?"Release":"Extra",cell.case,cell.role,cell.server].join("/");
  if(!groups.has(name))groups.set(name,new Map());
  const row=groups.get(name);
  if(!peers.includes(cell.actor)||row.has(cell.actor))throw Error("Ambiguous comparison");
  row.set(cell.actor,cell);
 }
 let measurements=0,grades=0;
 const earlier=[...new Set(bench.rows.map(r=>r.profile))].map(profile=>
  peers.map(k=>bench.rows.find(r=>r.profile===profile&&r.actor===k)));
 const benchmarks=[uploads,...native,...earlier];
 if(f==="All"&&!query)coverageByRole(by("note"),benchmarks);
 if(f==="All")for(const rows of benchmarks){
  const max=Math.max(0,...rows.filter(r=>r&&!r.partial).map(r=>r.values[key][0]));
  const show=rows.map(includeBenchmark);
  if(!show.some(Boolean))continue;
  const tr=el(by("rows"),"tr",""),first=rows.find(Boolean),th=el(tr,"th",first.name);
  const unit=first.label||label;
  th.setAttribute("scope","row");el(th,"small",unit);
  el(th,"small",first.build?"400 GETs/s · "+first.core.slice(0,7):first.measured?"2 × 1 KiB · "+first.core.slice(0,7):
   first.groups_hz+" groups/s · "+first.sockets+" socket(s) · "+bench.core.slice(0,7));
  if(first.build)el(th,"small","libcoap "+first.build.c_build.split("stock ").at(-1)+" · "+first.build.libcoap.slice(0,8));
  rows.forEach((r,i)=>{
   const td=el(tr,"td","");
   if(!r){
    const actor=peers[i]==="coaptic"?"coaptic-async":peers[i];
    td.textContent=first.version?"BLOCKED · "+actor:"Not tested";return
   }
   if(!show[i]){td.textContent="·";return}
   measurements++;
   if(r.partial){
    const b=r.partial,d=el(td,"details","");
    el(d,"summary","Incomplete","partial");
    el(td,"small","Timing "+b.status,style(b.status));
    el(td,"small","CPU inconclusive","dim");
    if(b.complete){
     el(d,"p",b.resolved+"/"+b.complete+" observed windows at all CPU floors.");
     el(d,"p",b.complete+"/"+b.attempts+" complete · "+b.passed+" passed · "+b.late+" late of "+b.completed+
      " verified GETs. No eight-window estimate. "+r.limits+".");
    }else el(d,"p","No observed windows. "+r.limits+".");
    el(d,"small",r.version);
    el(d,"small","Validation "+r.suite+" · Coaptic "+r.core);
    for(const w of r.measured)link(d,w.evidence);
    return;
   }
   const floor=r.build?r.floor:r.measured?data.meta_field.policy.floor:bench.minimum_ticks;
   const v=r.values[key],ticks=r.values.ticks[key],under=ticks?.filter(t=>t<floor).length;
   const d=el(td,"details","");
   el(d,"summary",under?"Unresolved":decimal(v[0]),under?"partial":"");
   if(!under&&v.length===3){
    const meter=el(td,"div","","relativeBar");
    meter.setAttribute("role","img");el(meter,"i","").style.width=(100*v[0]/(max||1))+"%";
    meter.setAttribute("aria-label",r.actor+" · "+r.name+" · "+decimal(v[0])+" "+unit);
    el(td,"small","["+decimal(v[1])+", "+decimal(v[2])+"]");
   }
   if(r.build){
    if(r.version)el(d,"small",r.version);
    el(td,"small",r.assessment,style(r.timed));
    el(td,"small",r.cpu,"dim");
   }
   else if(r.measured)el(td,"small","Atomic "+r.atomic+" · timed "+r.timed,style(r.timed));
   if(under)el(d,"p",under+"/"+ticks.length+" windows below CPU floor. Raw median "+decimal(v[0])+" ["+decimal(v[1])+", "+decimal(v[2])+"].");
   el(d,"p",unit+" · "+r.limits);
   if(ticks)el(d,"small","CPU ticks "+ticks.join(", "));
   if(r.measured){
    el(d,"small",(r.build?r.assessment+" · "+r.cpu:r.timed==="PASS"?"CPU unresolved":"CPU ineligible")+" · Validation "+r.suite+" · Coaptic "+r.core);
    for(const w of r.measured)link(d,w.evidence);
    return;
   }
   el(d,"p",r.values.n[0]+" verified · "+r.values.misses[0]+" late");
   for(const w of r.windows)el(d,"small","Window "+w.index+" · "+decimal(w[key]));
   link(d,bench.source);
  });
 }
 for(const group of groups.values()){
  const r=group.values().next().value;
  const scope=r.scheduled?"Release":"Extra",role=r.role==="pair"?"client → "+r.server:r.role;
  const selected=peers.map(actor=>{
   const c=group.get(actor);
   return c&&(f==="All"||f===c.status)&&matchAssignment(c,query,match,
     [scope,c.case,c.actor,role,c.status,c.requirement,queryMode(c)].join(" "));
  });
  if(!selected.some(Boolean))continue;
  const tr=el(by("rows"),"tr",""),th=el(tr,"th",r.case);th.setAttribute("scope","row");
  el(th,"small",scope+" · "+role);
  peers.forEach((actor,i)=>{
   const cell=group.get(actor),td=el(tr,"td","");
   if(!selected[i]){td.textContent=cell?"·":"—";return}
   grades++;
   const mode=queryMode(cell);
   const b=el(td,"button",cell.status+mode,style(cell.status));
   b.setAttribute("aria-label",scope+" "+r.case+" · "+actor+" "+role+" · "+cell.status+mode);
   b.onclick=()=>detail(cell);
  });
 }
 by("count").textContent=(measurements+grades)+" cells · "+measurements+" benchmarks · "+grades+" verdicts";
}

function draw(){
 by("blockBars").replaceChildren();
 by("blockBars").hidden=page!==34||Boolean(by("query").value.trim());
 by("rows").replaceChildren();by("head").replaceChildren();by("note").replaceChildren();by("note").textContent="";
 const q=by("query").value.trim().toLowerCase(),f=by("status").value;
 const match=s=>s.toLowerCase().includes(q);
 [...by("nav").children].forEach((b,i)=>b.setAttribute("aria-pressed",i===page));
 by("costLabel").hidden=page!==0;
 by("paceLabel").hidden=page!==39;
 const cost=by("cost").value;
 by("archived").hidden=page!==28 && page!==31;
 by("measureLabel").hidden=page!==42||f!=="All";
 by("statusTitle").textContent=page===42?"Protocol result":"Result";
 by("statusLabel").hidden=page>1 && page!==4 && page!==42 && page!==43 && page!==44 && page!==32 && page!==36 && page!==40;by("title").textContent=pages[page];let n=0;
 if(page===42){compareLibraries(match,f);return}
 if(page===47||page===48){
  const five=page===48,m=five?data.five_native:data.two_clients;
  by("intro").textContent="Unprotected Windows loopback · two native Coaptic clients at 200 GETs/s each · one server · 16 s planned per window. Each client needs fewer than 32 missed starts and fewer than 32 late completions per 3,200 GETs at 5 ms. Shared timing also requires at least 15.84 s overlap and bounded wall and CPU intervals. Simultaneous body retention is unverified.";
  by("note").textContent="Coaptic "+m.core.slice(0,7)+" · stock libcoap "+m.build.libcoap.slice(0,8)+". CPU differences use Coaptic minus the named server. "+m.policy.cpu+" "+m.policy.limits+" ";
  link(by("note"),five?"FIVE-NATIVE.md":"TWO-PEER.md");link(by("note"),m.plan);link(by("note"),m.manifest);
  if(five)for(const [path,file] of [[data.server_path,"NATIVE-PATH.md"],[data.server_rate,"NATIVE-RATE.md"]]){
   const panel=el(by("note"),"details",""),rate=path.policy.rate;
   el(panel,"summary","Separate diagnostic · one client · 64 B · "+rate+"/s · async, Mio and libcoap");
   const done=path.windows.reduce((n,w)=>n+w.work.completed,0);
   el(panel,"p",done.toLocaleString("en-US")+" verified GETs at "+rate+"/s. Each difference is the median of three rounds, left minus right. Every round must exceed the largest same-mode repeat gap in the same direction. CPU time also requires sufficient ticks and agreement with cycles.");
   const direction=sign=>sign>0?"higher":sign<0?"lower":"inconclusive";
   for(const d of path.comparisons){
    el(panel,"p",d.left+" − "+d.right+" · "+(d.cycles.median>0?"+":"")+Math.round(d.cycles.median).toLocaleString("en-US")+" cycles/GET · repeat gap "+Math.round(d.cycles.guard).toLocaleString("en-US")+" · cycles "+direction(d.cycle_signal)+" · CPU time "+direction(d.cpu_signal));
   }
   const floors=path.windows.filter(w=>Math.min(w.server_cost.ticks,w.client.ticks)>=20).length;
   el(panel,"p","These are whole server paths. "+floors+"/"+path.windows.length+" windows met both CPU floors. "+(path.error?"The first attempt stopped at a missing checker function and is excluded.":"Eight source modules were checked. Compiler checks cover window boundaries only."));
   link(panel,file);
  }
  const details=el(by("note"),"details","");
  el(details,"summary","Paired server CPU differences and noise thresholds");
  const profiles=m.comparisons.flatMap(c=>five?Object.entries(c.pairs).map(([peer,p])=>({...p,size:c.size,peer})):[{...c,peer:"libcoap"}]);
  for(const c of profiles){
   if(!c.rounds.length){
    el(details,"p",c.size+" B · "+c.peer+" · "+c.direction+" · "+c.reasons.join(", "));continue;
   }
   const fmt=v=>(v/1000).toFixed(2);
   el(details,"p",c.size+" B · "+c.peer+" · "+c.direction+" · paired Δ µs/GET "+c.rounds.map(r=>fmt(r.delta)).join(", ")+
    " · noise threshold "+fmt(c.guard_ns)+" µs · "+c.reasons.join(", "));
  }
  header(["Server","Body B",five?"Round / visit":"Round / arm","Client","Client timing","Shared timing","GETs","Late","Missed starts","Scheduled p99 ms","Service p99 ms","Jitter ms","Client CPU µs/GET","Client ticks","Window evidence"]);
  for(const w of m.windows){
   if(w.interrupted){
    if(match([w.server,w.size,w.arm,"BLOCKED",w.evidence].join(" "))){
     const tr=el(by("rows"),"tr","");n++;
     const td=el(tr,"td",w.server+" · "+w.size+" B · "+w.arm+" · BLOCKED · "+(w.interrupted.reason||"interrupted")+" ");
     td.setAttribute("colspan",15);link(td,w.evidence);
    }
    continue;
   }
   for(const [side,r] of Object.entries(w.clients)){
    const result=r.timing?"PASS":"FAIL",cost=w.costs[side],s=w.costs.server;
    const shared=w.timing?"PASS":"FAIL";
    if(!match([w.server,w.size,w.arm,side,result,shared,w.evidence].join(" ")))continue;
    const tr=el(by("rows"),"tr","");n++;
    const ms=v=>(v/1e6).toFixed(4),us=v=>(v/1000).toFixed(2);
    [w.server,w.size,(w.turn+1)+" / "+(five?w.repeat+1:w.arm),side,result,shared,r.completed,r.late,r.missed_starts,
     ms(r.scheduled_p99_ns),ms(r.service_p99_ns),ms(r.jitter_ns),
     cost.ticks<m.policy.min_cpu_ticks?"Unresolved":us(cost.cpu_ns_per_completion),cost.ticks]
     .forEach((v,i)=>el(tr,"td",v,i===4?style(result):i===5?style(shared):""));
    const d=el(el(tr,"td",""),"details","");
    el(d,"summary",w.cpu_floor?"All CPU floors met":"Below CPU floor");
    el(d,"p","Shared server · "+w.completed+" GETs · at least "+ms(w.overlap_floor_ns)+" ms overlap. Raw CPU µs/GET · "+
     us(s.cpu_ns_per_completion)+" server ("+s.ticks+" ticks), "+us(cost.cpu_ns_per_completion)+" "+side+" client.");
    if(five)el(d,"p","Before timing · "+ms(w.launch_ns)+" ms server launch through socket and any ledger checks · "+
     ms(w.bootstrap_ns)+" ms for both client launches, bootstrap and warmup · "+ms(w.setup_ns)+" ms total.");
    if(five)el(d,"p","Direct wall "+ms(w.wall_ns)+" ms · maximum start delay "+ms(r.start_max_ns)+
     " ms · maximum service "+ms(r.service_max_ns)+" ms · "+r.beyond_second+" scheduled completions at or beyond 1 s.");
    link(d,w.evidence);
   }
  }
  by("count").textContent=n+" rows";return;
 }
 if(page===46){
  const a=data.reclaim,b=data.four,c=data.metadata.depth,e=data.metadata.four;
  by("intro").textContent="Windows loopback · 64 B Block1 · four sender ports. Hold 960 B of each 1 KiB upload. Finish one, complete a fresh upload, then finish the remaining originals. A depth passes only with atomic replies, correct counters and successful reuse.";
  by("note").textContent="Three-slot control and four independent peers · "+b.same+" of "+b.controls+" repeated trials matched every request and reply. "+b.identical+" of "+b.observed+" exchanges are in matching trials. App cost for the fourth receive slot · "+b.delta.four+" B at 4,096 B capacity or "+b.delta.short4+" B at 1,024 B. Separate profiles. No memory rank.";
  const notes=el(by("note"),"details","");
  const delta=el(by("note"),"details","");delta.open=true;
  el(delta,"summary","App size · "+a.core.slice(0,7)+" to "+c.core.slice(0,7)+" · "+(c.same+e.same)+" of 28 trials matched");
  el(delta,"p",c.policy.acceptance+" App size includes one transmit slot. The three-slot control appears twice.");
  const cost=el(delta,"table",""),row=el(cost,"tr","");
  for(const h of ["RX slots × B","Before B","After B","Saved B","Goal B"])el(row,"th",h).setAttribute("scope","col");
  for(const [label,run] of [["Depth",c],["Four",e]]){
   for(const [k,sz] of Object.entries(run.sizes)){
    const line=el(cost,"tr","");el(line,"th",run.policy.modes[k].join(" × ")+" · "+label).setAttribute("scope","row");
    for(const n of [sz+run.saved[k],sz,run.saved[k],run.required[k]])el(line,"td",n);
   }
   el(delta,"p",label+" · change "+run.status+" · "+run.identical+" of "+run.exchanges+" exchanges in matching trials. Service failures below still count.");
  }
  const tests=data.metadata_checks,proof=el(by("note"),"details","");
  el(proof,"summary","Standalone Rust checks · "+tests.core.slice(0,7)+" · "+tests.jobs.all.passed+" all features · "+tests.jobs.bare.passed+" minimal");
  el(proof,"p",tests.limits);
  for(const [k,v] of Object.entries(tests.jobs)){
   el(proof,"p",tests.commands[k]+" · "+v.passed+" passed · "+v.ignored.length+" ignored");
   for(const test of v.guards)el(proof,"small",test);
  }
  link(proof,tests.evidence);
  const hints=data.size1,szbox=el(by("note"),"details","");
  el(szbox,"summary","Initial Size1 · "+hints.same+" of 14 matched · "+hints.estimates+" estimates");
  el(szbox,"p","RFC 7959 §4 · "+hints.policy.procedure+" "+hints.policy.acceptance);
  el(szbox,"p","Fresh workers and ports use the same sender roles and sampling points. Each first block costs four extra bytes. Matching trials compare every reply and every request after removing only the verified estimate. Service grades are separate.");
  el(notes,"summary","Controls, readbacks and memory boundaries");
  for(const k of ["setup","procedure","expected","memory","limits","acceptance"])el(notes,"p",b.policy[k]);
  el(notes,"p","The fourth sender also performs counter GETs. Prefixes are complete up to 960 bytes. A four-admission peer may have more room. A fresh effect alone cannot prove the same physical slot was reused.");
  link(notes,"BLOCK1.md");
  header(["Server · slots × B","Two","Three","Four","Held","Refusals","New effect","Survivors","M clear","App B","Private KiB¹","Peak KiB²"]);
  el(by("note"),"small","¹ After the fourth offer. ² At drain. Open each server for all nine readings.");
  for(const [tag,run] of [["Base",a],["Repeat",b],["Depth",c],["Four",e],["Size1",hints]])for(const r of run.rows){
   const shape=run.policy.modes[r.arm];
   const name=shape?"Coaptic "+shape.join(" × "):r.actor+" "+data.versions[r.actor];
   const order=r.lanes.join(""),verdicts=r.targets;
   const refused=r.refused.map(v=>v.code).join(", ")||"—";
   if(!match([name,tag,order,refused,r.arm,run.suite,run.core,...verdicts].join(" ")))continue;
   n++;
   const tr=el(by("rows"),"tr",""),th=el(tr,"th",""),d=el(th,"details","");
   th.setAttribute("scope","row");
   el(d,"summary",name+" · "+tag+" "+order+" · "+run.core.slice(0,7));
   el(d,"p","Counters · "+r.counts.join(" → ")+". "+r.requests+" exchanges. Early effect · "+(r.early?"yes":"no")+". Single release confirmed · "+(r.release?"yes":"no")+".");
   for(const z of r.refused)el(d,"p","Port index "+z.lane+" · block "+z.n+" · "+z.code+" · "+(z.fresh?"fresh":"original"));
   if(r.matched!==undefined&&r.matched!==null)el(d,"p",r.matched?"Matches the corresponding control.":"Differs from the corresponding control.");
   const series=el(d,"table",""),hd=el(series,"tr","");
   for(const col of ["Observation","Private KiB","Peak KiB"])el(hd,"th",col).setAttribute("scope","col");
   run.points.forEach((label,i)=>{
    const line=el(series,"tr","");
    el(line,"th",label).setAttribute("scope","row");el(line,"td",r.private[i]/1024);el(line,"td",r.peak[i]/1024);
   });
   el(d,"p","Validation "+run.suite+" · Coaptic comparison "+run.core);
   link(d,r.evidence);
   for(const v of verdicts)el(tr,"td",v,style(v));
   for(const cell of [r.held,refused,r.fresh?"yes":"no",r.survivors,r.m_clear,run.sizes[r.arm]??"—",r.private[4]/1024,r.peak[8]/1024])el(tr,"td",cell);
  }
  by("count").textContent=n+" rows";
  return;
 }
 if(page===45){
  const a=data.meta_field,p=a.policy,ms=v=>(v/1e6).toFixed(3);
  by("intro").textContent="Coaptic "+a.core.slice(0,7)+" and "+data.field.core.slice(0,7)+" · Unprotected Windows loopback · 97 pairs/s · 64 B blocks. Each pair needs two complete 1 KiB PUT receipts and a counter increase of two. Timed service requires atomic Continue replies and zero late pairs.";
  by("note").textContent="Ten measured windows per server per run. Match rows by revision. Pilots check complete work and the transcript. Only measured windows count toward the timing grade. Different host loads prevent attributing a shift across runs to one change. Values are window medians [minimum, maximum]. Pilots stay separate. Timings include queueing from scheduled release through the independent counter read. CPU is shown even when a server fails. No qualification or memory rank.";
  const info=el(by("note"),"details","");
  el(info,"summary","Workload, eligibility and evidence");
  for(const key of ["requirement","procedure","seed","oracle","acceptance"])el(info,"p",p[key]);
  for(const run of [a,data.field]){
   el(info,"p","Coaptic "+run.core+" · validation "+run.suite+" · "+run.policy.rfc.join(", "));
   el(info,"p",run.policy.applicability+" "+run.policy.limits);
  }
  link(info,"BLOCK1.md");
  const late=el(by("note"),"details","");
  el(late,"summary","Where the deadline was reached · both revisions");
  el(late,"p","Read left to right. Count each late pair once. The preceding pair can finish at or after this pair’s deadline. Next check the stamps just before each socket call. If both precede the deadline, compare the first stamp through counter verification to the scheduled slot. Equality counts as late. Streaks reset each window. Driver time is included. This retrospective breakdown does not change a grade.");
  const crossings=el(late,"table",""),labels=el(crossings,"tr","");
  for(const s of ["Server · run","Late","Previous pair","First stamp","Second stamp","Both early, ≥ slot","Both early, < slot","Longest streak · median [range]"])el(labels,"th",s).setAttribute("scope","col");
  for(const pair of a.results)for(const run of [a,data.field]){
   const r=run.results.find(z=>z.actor===pair.actor),tr=el(crossings,"tr","");
   el(tr,"th",r.actor+" · "+run.core.slice(0,7)).setAttribute("scope","row");
   for(const v of [r.misses,r.trace.previous,r.trace.first,r.trace.second,r.trace.full,r.trace.short])el(tr,"td",String(v));
   const [mid,lo,hi]=r.longest;
   el(tr,"td",mid+" ["+lo+", "+hi+"]");
  }
  const idle=data.rest;
  const curve=el(by("note"),"details","");
  el(curve,"summary","aiocoap 0.4.16 · after 260 s idle · fresh pair "+idle.reuse);
  el(curve,"p",idle.policy.procedure);
  el(curve,"p","At 260 s the net change was "+idle.remaining_pct.toFixed(2)+"% of the initial increase. The first window missed "+idle.misses+" of "+idle.groups+" pair deadlines. The counter went from "+idle.initial_effects+" to "+idle.final_effects+" on reuse. This is a separate observation.");
  const graph=el(curve,"table",""),hd=el(graph,"tr","");
  for(const s of ["Sample","Worker private KiB","Change KiB","Evidence"])el(hd,"th",s).setAttribute("scope","col");
  const ceiling=Math.max(...idle.series.map(z=>z.private));
  for(const z of idle.series){
   const tr=el(graph,"tr","");
   el(tr,"th",z.label).setAttribute("scope","row");
   const size=el(tr,"td",String(z.private/1024));
   el(el(size,"div","","relativeBar"),"i","").style.width=100*z.private/ceiling+"%";
   el(tr,"td",String(z.change/1024));
   link(el(tr,"td",""),z.path);
  }
  el(curve,"p",idle.policy.limits);
  el(curve,"p","Validation "+idle.suite);
  const contrast=el(by("note"),"details","");
  el(contrast,"summary","Coaptic minus each peer · CPU and repeat spread");
  el(contrast,"p","Compare each pair in the same round and half. Negative means lower cost for Coaptic. Gaps compare repeats of the same image. Only server CPU time receives a separation check.");
  const format=(v,unit=1)=>v.map((n,i)=>(i===1?" [":i===2?", ":"")+(n/unit).toFixed(3)+(i===2?"]":"")).join("");
  for(const run of [a,data.field])for(const c of run.comparisons){
   const box=el(contrast,"details","");
   el(box,"summary",run.core.slice(0,7)+" vs "+c.peer+" · "+c.server_time);
   for(const t of c.controls){
    const unit=t.metric==="cycles"?"cycles":"ns";
    el(box,"p",t.process+" · "+format(t.margin)+" "+unit+" per PUT. Lower in "+t.lower+"/10, higher in "+t.higher+"/10. "+t.beyond+" beyond largest gap "+(t.gap/(2*p.groups)).toFixed(3)+".");
    for(const [i,r] of t.rounds.entries())el(box,"small","Round "+i+" · primary, repeat, Coaptic and peer gaps · "+[r.primary,r.repeat,r.coaptic,r.peer].map(v=>(v/(2*p.groups)).toFixed(3)).join(" / ")+" · windows "+r.indices.join(", "));
   }
  }
  header(["Server","Atomic","Timed service","Late / 5,120","Scheduled p99 ms","Worst ms","Jitter ms","PUT/s","Server CPU µs/PUT","Driver CPU µs/PUT"]);
  for(const pair of a.results)for(const run of [a,data.field]){
   const r=run.results.find(z=>z.actor===pair.actor);
   if(!match([r.actor,run.versions[r.actor],r.atomic,r.timing,run.core,p.case].join(" ")))continue;
   const tr=el(by("rows"),"tr",""),th=el(tr,"th",""),detail=el(th,"details","");
   th.setAttribute("scope","row");n++;
   el(detail,"summary",r.actor+" "+run.versions[r.actor]+" · "+run.core.slice(0,7));
   const bytes=run.bytes[r.actor];
   el(detail,"p",r.confirmed+" confirmed effects. "+r.m_clear+" Continue replies with M clear. Each window had "+bytes.sent+" request bytes and "+bytes.received+" reply bytes.");
   el(detail,"p",r.late_start+" already late by the first stamp, including "+r.trace.previous+" previous-pair overruns. Another "+r.late_finish+" reached the deadline afterward. The first pair includes an initial GET.");
   el(detail,"p","Send-to-counter p99 ms "+format(r.sent_p99,1e6)+" excludes delay before the first send. Server private change KiB "+format(r.private_change,1024)+" compares process samples before and after active work. This cannot establish a leak.");
   for(const role of ["server","driver"])el(detail,"p",role+" · cycles/PUT "+format(r[role].cycles)+" · private KiB "+format(r[role].private,1024)+" · peak working KiB "+format(r[role].peak,1024));
   for(const w of run.windows.filter(w=>w.actor===r.actor)){
    const d=el(detail,"details","");
    el(d,"summary",w.index+" · "+w.arm+" · "+w.misses+" late");
    const t=w.trace;
    el(d,"p","Late at previous pair / first stamp / second stamp / full slot / shorter interval · "+[t.previous,t.first,t.second,t.full,t.short].join(" / ")+". Longest streak "+t.longest+".");
    el(d,"p",w.verified+" PUTs · scheduled p50 / p99 "+ms(w.p50)+" / "+ms(w.p99)+" ms · "+w.per_s+" PUT/s");
    for(const role of ["server","driver","launcher"])if(w[role])el(d,"p",role+" · "+ms(w[role].cpu_ns)+" ms active CPU · "+ms(w[role].idle_ns)+" ms idle CPU");
    link(d,w.evidence);
   }
   el(tr,"td",r.atomic,style(r.atomic));el(tr,"td",r.timing,style(r.timing));
   el(tr,"td",r.misses);el(tr,"td",format(r.p99,1e6));el(tr,"td",ms(r.maximum));
   el(tr,"td",format(r.jitter,1e6));el(tr,"td",format(r.per_s));
   for(const role of ["server","driver"]){
    const cell=el(tr,"td",format(r[role].cpu_us));
    el(cell,"small",r[role].at_floor+"/10 at CPU floor or higher");
   }
  }
  by("count").textContent=n+" server runs";return
 }
 if(page===44){
  const g=data.ordering,runs=[data.axes[0],...g.extra];
  by("intro").textContent="Which upload got credit? Read across each row to change when the designated upload finished. Read down to change when it opened. Expand a cell to inspect its replies and counter reads.";
  by("note").textContent=g.boundary+" Filters select individual trials by atomic verdict or text. A dash means no matching trial.";
  const scope=el(by("note"),"details","");
  el(scope,"summary","Setup, expected results and evidence");
  for(const a of runs){
   const p=a.policy;
   el(scope,"p",p.id+" · validation "+a.suite+" · Coaptic "+a.core+" · "+a.span_s.toFixed(3)+" s including startup and quiet intervals.");
   for(const k of ["setup","procedure","obligation","expected","limits"])el(scope,"p",p[k]);
   el(scope,"p","RFC "+p.rfc.join(", RFC ")+" · "+p.oracle);
   link(scope,a.evidence);
  }
  link(scope,"BLOCK1.md");
  const samples=el(by("note"),"details","");
  el(samples,"summary","Worker observations · all 90 trials, independent of filters");
  el(samples,"p",g.observations.note);
  el(samples,"p","KiB · median [minimum, maximum] for six trials. The order shows which opening position finished next, starting at zero.");
  const table=el(samples,"table",""),heading=el(table,"tr","");
  for(const title of ["Server","Order","Correct","Atomic","Private after GET","Private at 3 prefixes","Private on reuse","Peak working set"])el(heading,"th",title).setAttribute("scope","col");
  for(const v of g.observations.groups){
   const tr=el(table,"tr","");
   el(tr,"th",v.actor).setAttribute("scope","row");
   for(const value of [g.positions[v.run].join(" → "),v.attributed+"/6",v.atomic+"/6"])el(tr,"td",value);
   for(const measure of [v.private[0],v.private[3],v.private[5],v.peak]){
    const [median,low,high]=measure.map(n=>n/1024);
    el(tr,"td",median+" ["+low+", "+high+"]");
   }
  }
  header(["Server","Opened","Finished 1st","Finished 2nd","Finished 3rd","Reuse","Atomic"]);
  const ratio=(xs,test)=>xs.filter(test).length+" / "+xs.length;
  for(const actor of peers)for(let i=0;i<3;i++){
   const version=actor==="coaptic"?runs[0].core.slice(0,7):runs[0].versions[actor];
   const name=version.startsWith(actor)?version:actor+" "+version;
   const groups=g.cells.filter(c=>c.actor===actor&&c.opened===i).map(c=>c.trials.flatMap(t=>{
    const a=runs[t.run],r=a.rows[t.index];
    const key=[name,t.outcome,a.rotation||a.axis,r.status,a.suite,actor==="coaptic"?a.core:""].join(" ");
    return match(key)&&(f==="All"||r.status===f)?[{t,a,r}]:[];
   }));
   const selected=groups.flat();
   if(!selected.length)continue;
   n++;const tr=el(by("rows"),"tr","");
   el(tr,"th",name).setAttribute("scope","row");
   el(tr,"td",["1st","2nd","3rd"][i]);
   for(const xs of groups){
    if(!xs.length){el(tr,"td","—");continue}
    const good=x=>x.r.attributed;
    const cell=el(el(tr,"td",""),"details","");
    const bad=[...new Set(xs.filter(x=>!good(x)).map(x=>x.t.outcome))];
    el(cell,"summary",ratio(xs,good)+(bad.length?" · "+bad.join(", "):""),bad.length?"fail":"pass");
    for(const {t,a,r} of xs){
     const closing=g.positions[t.run].map(j=>r.lanes[j]);
     el(cell,"p",t.outcome+" · "+(a.rotation||a.axis)+" #"+r.index+" · atomic "+r.status+" · M clear "+r.m_clear+" · reuse "+(r.reused?"yes":"no"));
     el(cell,"p","Expected lane "+r.selected+" · opened "+r.lanes.join(" → ")+" · finished "+closing.join(" → "));
     el(cell,"p","Replies then reuse "+r.replies.join(" / ")+" · counts "+r.counts.join(" ")+" · "+r.requests+" exchanges");
     el(cell,"p","Worker KiB · private "+r.private.map(n=>n/1024).join(" → ")+" · peak working set "+r.peak.map(n=>n/1024).join(" → "));
     link(cell,a.evidence+"#/windows/"+r.index);
    }
   }
   for(const test of [x=>x.r.reused,x=>x.r.status==="PASS"])el(tr,"td",ratio(selected,test),selected.every(test)?"pass":"fail");
  }
  by("count").textContent=n+" rows";return
 }
 if(page===43){
  const runs=[data.marked,...data.axes],nameOf=a=>a.axis||"distinct";
  by("intro").textContent="Which PUT advanced the counter? Three uploads start with different 960 B prefixes and end with the same 64 B block. The fixture should accept one designated body, reject the other two, then accept a fresh upload.";
  by("note").textContent="A lane identifies an upload. With shared-port all three use one socket. With shared-tag separate ports use the same tag. Distinct varies both. Atomic service also requires M set on Continue. ";
  const summary=el(by("note"),"details","");summary.open=true;
  el(summary,"summary","All 90 trials · correct initial lane / fresh reuse / atomic service · each out of six");
  const table=el(summary,"table",""),first=el(table,"tr","");
  for(const title of ["Server",...runs.map(nameOf)])el(first,"th",title).setAttribute("scope","col");
  for(const actor of peers){
   const tr=el(table,"tr","");el(tr,"th",actor).setAttribute("scope","row");
   for(const a of runs){
    const list=a.rows.filter(r=>r.actor===actor);
    const counts=[list.filter(r=>r.attributed).length,list.filter(r=>r.reused).length,list.filter(r=>r.status==="PASS").length];
    el(tr,"td",counts.join(" / "),counts.some(n=>n<6)?"fail":"pass");
   }
  }
  for(const a of runs){
   const p=a.policy,scope=el(by("note"),"details","");
   el(scope,"summary",nameOf(a)+" · procedure, expected results and limits");
   for(const k of ["setup","procedure","obligation","expected","seed","limits"])el(scope,"p",p[k]);
   el(scope,"p","Validation "+a.suite+" · Coaptic "+a.core+" · RFC "+p.rfc.join(", RFC ")+" · "+p.oracle);
   el(scope,"p",a.boundary);
   el(scope,"p",a.span_s.toFixed(3)+" s including startup and quiet intervals. Counts show initial, three prefixes, three finals and both sides of reuse.");
   link(scope,"BLOCK1.md");
  }
  header(["Server","Identity","Atomic","M clear","Correct lane","Reuse","Window","Final order","Expected lane","Responses in order, then reuse","Effect counts"]);
  for(const a of runs)for(const r of a.rows){
   const version=a.versions[r.actor],name=version.startsWith(r.actor)?version:r.actor+" "+version;
   if(!match([name,nameOf(a),r.status,r.attributed?"recognized":"missed",a.suite,r.actor==="coaptic"?a.core:""].join(" "))||(f!=="All"&&r.status!==f))continue;
   n++;const tr=el(by("rows"),"tr",""),d=el(el(tr,"th",""),"details","");
   el(d,"summary",name);el(d,"p",r.requests+" exchanges · "+(r.duration_ns/1e6).toFixed(3)+" ms including startup and quiet interval.");
   link(d,a.evidence+"#/windows/"+r.index);
   el(tr,"td",nameOf(a));el(tr,"td",r.status,style(r.status));
   [r.m_clear,r.attributed?"yes":"no",r.reused?"yes":"no",r.index,[...r.lanes].reverse().join(" → "),r.selected,r.replies.join(" / "),r.counts.join(" ")].forEach(x=>el(tr,"td",x));
  }
  by("count").textContent=n+" rows";return
 }else if(page===41){
  const a=data.first_put,p=a.policy,ms=v=>(v/1e6).toFixed(3);
  by("intro").textContent="Independent method 3 setup and first OSCORE PUT · Windows loopback. Coaptic with libedhoc and an aiocoap application peer. Each trial required the exact 27-byte request and 28-byte reply.";
  by("note").textContent="Observed milliseconds by Coaptic role. The two directions measure different observer work. Rust debug settings differ. No speed ranking.";
  const scope=el(by("note"),"details","");
  el(scope,"summary","Protocol checks, observed intervals and limits");
  for(const k of ["profile","procedure","expected","timing","limits","grades"])el(scope,"p",p[k]);
  el(scope,"p","Validation "+a.suite+" · libedhoc "+a.native+" · RFC "+p.rfc.join(", RFC ")+" · "+p.oracle);
  el(scope,"p",a.boundary);
  link(scope,"PROGRESS.md");
  const group=el(by("note"),"details","");group.open=true;
  el(group,"summary","All four groups · median [min, max] and largest same-build repeat difference in ms");
  const tbl=el(group,"table",""),top=el(tbl,"tr","");
  for(const s of ["Build and role","Verified","M1–M4","PUT–ACK","M1–verified"])el(top,"th",s);
  for(const r of a.overview){
   const tr=el(tbl,"tr","");
   el(tr,"th",r.core.slice(0,7)+" · "+r.role);
   el(tr,"td",r.count);
   for(const k of ["setup","put","verified"]){
    const [med,lo,hi,delta]=r[k].map(ms);
    el(tr,"td",med+" ["+lo+", "+hi+"] Δ "+delta);
   }
  }
  header(["Coaptic","Role","Round","Run","Trial","M1–M4 ms","PUT–ACK ms","M1–verified ms","Evidence"]);
  for(const r of a.rows){
   const kind=r.repeat?"Repeat":"Primary";
   if(!match([r.core,r.role,kind,r.status,a.native,a.suite].join(" ")))continue;
   n++;
   const tr=el(by("rows"),"tr","");
   el(tr,"th",r.core.slice(0,9));
   for(const s of [r.role,r.round,kind,r.status,ms(r.setup),ms(r.put),ms(r.verified)])el(tr,"td",s);
   link(el(tr,"td",""),r.evidence);
  }
  by("count").textContent=n+" rows";return
 }else if(page===40){
  const a=data.direct,p=a.policy;
  by("intro").textContent="Optional coap-rs 0.29.0 with router and EDHOC · sequential method 3, suite 2 · Windows loopback. Expected Content-Formats 65 / 64 / 65 / 64. Each attempt remains separate.";
  by("note").textContent="The format failures apply to this explicit profile. Shared Lakers code and unverified exports limit completed exchanges to PARTIAL. Original release grades are unchanged.";
  const scope=el(by("note"),"details","");
  el(scope,"summary","Evidence limits and repeat policy");
  for(const k of ["profile","procedure","expected","grades","repeat","limits"])el(scope,"p",p[k]);
  el(scope,"p","RFC "+p.rfc.join(", RFC ")+" · "+p.case+" · "+p.oracle);
  header(["Initiator → responder","Run","Profile","Formats M1–M4","CoAP bytes M1–M4","Session receipts","Observation"]);
  for(const r of a.rows){
   if((f!=="All" && f!==r.status)||!match([r.attempt,...r.pair,r.reason,r.status,r.suite,a.core,r.issue,r.binding].join(" ")))continue;
   n++;
   const tr=el(by("rows"),"tr",""),d=el(el(tr,"th",""),"details","");
   el(d,"summary",r.pair.join(" → "));
   el(d,"p","Validation "+r.suite+(r.release_pair.includes("coaptic")?" · Coaptic "+a.core:""));
   if(r.issue)el(d,"p",r.issue);
   if(r.binding)el(d,"p","Windows reported one wildcard bind for this port in the Python process. Packet origin was IPv4 loopback.");
   link(d,r.evidence);
   el(tr,"td",r.attempt);el(tr,"td",r.status,style(r.status));
   for(const s of [r.formats.join(" / "),r.sizes.join(" / "),r.receipts.join(", "),r.reason])el(tr,"td",s||"—");
  }
  by("count").textContent=n+" rows";return
 }else if(page===39){
  const a=by("paceRun").value===data.pace.core.slice(0,7)?data.pace:data.repeat;
  const p=a.policy,ms=value=>(value/1e6).toFixed(3);
  by("intro").textContent="Two concurrent 1 KiB uploads per group · 64 B blocks · 97 groups/s · 1,536 groups per window. Unprotected UDP on Windows loopback. Each group includes counter reads before and after both final blocks.";
  by("note").textContent=(a.floor_met?"All active readings cleared":"Some active readings missed")+" the 20-tick floor. CPU rank unresolved. The pilot is excluded from all differences. Each process row refers to the same set of uploads as its partner. ";
  by("intro").textContent+=" Coaptic "+a.core.slice(0,7)+" and stock libcoap 4.3.5. Each revision has its own C controls. Runs at different dates are unpaired.";
  const more=el(by("note"),"details","");
  el(more,"summary","Measurement rules and variation in four rotations");
  const summary=el(by("note"),"details","");summary.open=true;
  el(summary,"summary","Eight windows per server · median [minimum, maximum] including repeats");
  const fmt=([v,l,h],div)=>(v/div).toFixed(3)+" ["+(l/div).toFixed(3)+", "+(h/div).toFixed(3)+"]";
  for(const z of a.overview){
   el(summary,"p",(z.actor==="coaptic"?"Coaptic":"libcoap")+" · "+z.uploads+" uploads · "+z.misses+" late groups of "+z.groups+" · scheduled p99 "+fmt(z.p99_ns,1e6)+" ms · server "+fmt(z.cpu_us.server,1)+" µs CPU per upload.");
  }

  if(a.timing){
   for(const z of a.overview){
    const line=el(summary,"p","");
    el(line,"strong",z.actor+" · timing "+z.deadline+" · ",style(z.deadline));
    el(line,"span",z.late_start+" already late at first send · "+z.late_finish+" late afterward");
   }
   const clock=el(by("note"),"details","");
   el(clock,"summary","Timing margin and same-image variation");
   el(clock,"p","Finish before the next scheduled release in every group. Already late means the first send timestamp reached that deadline. The first group includes the initial counter read. No cause is assigned.");
   el(clock,"p","Window p99 in ms. Primary and repeat subtract libcoap from Coaptic. Gaps compare the same image within each round.");
   const grid=el(clock,"table",""),h=el(grid,"tr","");
   for(const k of ["Round","Primary","Repeat","Coaptic gap","libcoap gap","Windows"])el(h,"th",k).setAttribute("scope","col");
   for(const v of a.timing){
    const tr=el(grid,"tr","");
    el(tr,"th",v.round).setAttribute("scope","row");
    for(const k of ["primary","repeat","coaptic","libcoap"])el(tr,"td",(v[k]/1e6).toFixed(4));
    el(tr,"td",v.windows.join(", "));
   }
   link(clock,"BLOCK1.md");
  }
  const controls=el(by("note"),"details","");
  el(controls,"summary","Do the primary and repeat measurements agree?");
  el(controls,"p",a.sensitivity_policy);
  for(const s of a.sensitivity){
   el(controls,"p",s.role+" · CPU and cycles gave opposite signs in "+s.opposite_signs+" of 8 pairings. Each window confirmed "+s.work+" uploads.");
   for(const v of s.measures){
    const unit=v.metric==="cpu_ns"?"ns":"cycles",per=n=>(n/s.work).toFixed(3);
    const box=el(controls,"details","");
    el(box,"summary",s.role+" · "+unit+" per PUT · "+v.reversals+"/4 rounds changed sign · "+v.beyond+"/8 exceeded repeat variation · "+v.ties+" ties");
    el(box,"p","Coaptic minus libcoap. Largest same-image gap "+per(v.max_gap)+" "+unit+" per PUT. Windows are Coaptic, libcoap and their respective repeats.");
    for(const p of v.pairs)el(box,"p","Round "+p.round+" · primary "+per(p.primary)+" · repeat "+per(p.repeat)+" · Coaptic and libcoap gaps "+per(p.coaptic_gap)+" and "+per(p.libcoap_gap)+" · windows "+p.indices.join(", "));
   }
  }
  link(controls,a.evidence);
  for(const k of ["profile","schedule","oracle","acceptance","limits"])el(more,"p",p[k]);
  for(const r of a.totals){
   el(more,"p",r.role+" · "+r.at_floor+"/16 windows at the floor or above. Coaptic minus libcoap primary median CPU difference "+ms(r.median_difference_ns)+" ms, range "+r.range_ns.map(ms).join(" to ")+" ms. Maximum identical-program gap "+ms(r.max_repeat_ns)+" ms.");
   for(const pair of r.pairs)el(more,"p","Round "+pair.round+" · difference "+ms(pair.difference_ns)+" ms ("+(pair.pct??"unknown")+"%) · repeat difference "+ms(pair.repeat_difference_ns)+" ms · within-image gaps "+ms(pair.coaptic_repeat_ns)+" and "+ms(pair.libcoap_repeat_ns)+" ms.");
  }
  link(more,"BLOCK1.md");
  header(["Server and process","Window","µs CPU / PUT","Active CPU ms","Ticks","Idle CPU ms","Verified PUTs","PUT/s","p50 / p99 ms","Jitter ms","Worst ms","Late pairs","≥125 ms"]);
  for(const [label,rows,path,rev] of [["Full",a.rows,a.evidence,a.suite],["Pilot",a.pilot,a.pilot_evidence,a.pilot_suite]]){
   for(const w of rows)for(const role of ["server","driver"]){
    const r=w[role],name=w.actor==="coaptic"?"Coaptic 3 × 4096 B":"libcoap 4.3.5";
    const kind=w.arm.endsWith("-repeat")?"repeat":"primary";
    if(!match([name,role,label,kind,rev,a.core].join(" ")))continue;
    n++;
    const tr=el(by("rows"),"tr",""),d=el(el(tr,"th",""),"details","");
    el(d,"summary",name+" · "+role);
    el(d,"p",label+" window "+w.index+" · "+w.exchanges+" exchanges · "+w.verified+" uploads in "+ms(w.elapsed_ns)+" ms. Idle observation "+ms(w.idle_ns)+" ms.");
    el(d,"p",r.cycles+" active cycles · "+r.idle_cycles+" idle cycles · "+r.private/1024+" KiB private · "+r.peak_working/1024+" KiB peak working set.");
    if(w.late_start!==undefined)el(d,"p",w.late_start+" already late at first send · "+w.late_finish+" late afterward.");
    el(d,"p","Worst group "+w.worst_group+" · largest second-send slip "+ms(w.max_slip)+" ms.");
    el(d,"p","Validation "+rev+" · Coaptic "+a.core);
    link(d,path+"#/windows/"+w.index);
    [label+" "+w.round+" · "+kind,r.us_per_upload,ms(r.cpu_ns),r.ticks,ms(r.idle_ns),w.verified,w.per_s,
     ms(w.p50)+" / "+ms(w.p99),ms(w.jitter),ms(w.maximum),w.misses,w.misses_125].forEach(v=>el(tr,"td",v));
   }
  }
  by("count").textContent=n+" rows";return
 }else if(page===38){
  const a=data.depth,p=a.policy;
  by("intro").textContent="Three senders each offer a 960 B prefix of a 1 KiB upload. Finish in reverse order, then reuse the third socket. Unprotected Windows UDP loopback. One request at a time. Each order has a new server.";
  by("note").textContent="Two and Three are service targets. An explicit third refusal can pass Two. The original run did not grade Three. The handler accepts only the exact 1 KiB test body. Slot sizes are configured limits. Acknowledgements alone do not prove retention. No memory rank. ";
  const more=el(by("note"),"details","");
  el(more,"summary","What the memory readings and grades mean");
  for(const text of [p.obligation,p.procedure,p.expected,p.memory,p.limits])el(more,"p",text);
  el(more,"p","Private bytes are sampled after the third offer. Peak working set is the final high-water mark. Both include runtime overhead. App bytes measure only the bound Rust App including its fixed storage. No comparable internal size was measured for the other stacks.");
  el(more,"p","All six readings follow the initial counter, the first, second and third offers, completion of the originals, and fresh use.");
  link(more,"BLOCK1.md");
  header(["Server · receive slots","Two","Three","Prefixes ACKed","Confirmed","Fresh write","M clear","Port order","App B","Private KiB","Peak KiB"]);
  for(const [latest,prior] of [[data.window,data.compact],[data.compact,a]]){
   const summary=el(by("note"),"details","");summary.open=latest===data.window;
   el(summary,"summary","Coaptic "+latest.core.slice(0,7)+" against "+prior.core.slice(0,7)+" · fixed App bytes including one transmit slot · storage "+latest.status);
   el(summary,"p",latest.rows.filter(r=>r.matched).length+" / 14 service results matched. "+latest.identical+" / "+latest.exchanges+" request and response pairs matched byte for byte in the same lanes. Matching failures remain failures. Each row compares identical capacities. The workload uses classic Block1 and exercises the shared storage.");
   const table=el(summary,"table",""),h=el(table,"tr","");
   for(const text of ["Receive slots","Earlier App B","Current App B","Saved B","Minimum B"])el(h,"th",text);
   for(const [key,mode] of Object.entries(latest.modes)){
    const tr=el(table,"tr","");
    el(tr,"th",mode.join(" × ")+" B").setAttribute("scope","row");
    for(const v of [latest.before[key],latest.sizes[key],latest.saved[key],latest.required?.[key]??1])el(tr,"td",v);
   }
   el(summary,"p",latest.policy.acceptance);
  }
  for(const [label,run] of [["Window",data.window],["Compact",data.compact],["Depth",a],["Original",data.hold]])for(const r of run.rows){
   const mode=run.modes?.[r.arm],version=run.versions[r.actor];
   const name=r.actor==="coaptic"?"Coaptic "+run.core.slice(0,7)+" · "+(mode||[2,4096]).join(" × ")+" B":version.startsWith(r.actor)?version:r.actor+" "+version;
   const refused=r.refusal.map(v=>v.code+" at block "+v.step).join(", ");
   if(!match([label,name,r.arm,run.suite,run.core,refused,r.status,r.three].join(" ")))continue;
   n++;
   const tr=el(by("rows"),"tr",""),cell=el(tr,"th",""),d=el(cell,"details","");
   el(d,"summary",name+" · "+label);
   el(d,"p",r.requests+" exchanges · effects "+r.counts.join(" → ")+". "+(refused||"No refusal")+".");
   el(d,"p","Server private KiB · "+r.private.map(k=>k/1024).join(" / ")+". Peak working set KiB · "+r.peak.map(k=>k/1024).join(" / "));
   el(d,"p","Validation "+run.suite+" · Coaptic build in this set "+run.core);
   if(label==="Window")el(d,"p",(r.matched?"Same service result as Compact. ":"Different service result from Compact. ")+r.identical+" matching exchanges · exact wire match "+(r.wire_match?"yes":"no"));
   if(label==="Compact")el(d,"p",r.matched?"Same service result as the depth control.":"Changed service result. Compare this arm and port order against Depth.");
   link(d,run.evidence+"#/windows/"+r.index);
   el(tr,"td",r.status,style(r.status));
   el(tr,"td",r.three||"—",r.three?style(r.three):"dim");
   [r.held,r.complete,r.reused?"yes":"no",r.m_clear,r.lanes.join(" → "),run.sizes?.[r.arm]??"—",r.private[3]/1024,r.peak[5]/1024].forEach(v=>el(tr,"td",v));
  }
  by("count").textContent=n+" rows";return
 }else if(page===37){
  const c=data.phase,p=c.policy;
  by("intro").textContent=p.question+" Same two servers and 18 uploads in each window. Each process row describes the same work as its partner. Expand a row for all observations.";
  by("note").textContent=p.limits+" ";
  const more=el(by("note"),"details","");
  el(more,"summary","Workload and criteria");
  for(const text of [p.schedule,p.timing,p.acceptance,p.workload.requirement,p.workload.oracle,p.workload.limits])el(more,"p",text);
  el(more,"p","Offsets start from each window. No OS clock alignment was measured. Dispatch uses both timestamps just before sendto. A missed dispatch tolerance invalidates the experiment for both servers and the shared driver.");
  el(more,"p","Validation "+c.suite+" · Coaptic "+c.core);link(more,"BLOCK1.md");
  header(["Server and process","Release","Zero CPU / 8","≥20 ticks / 8","Outside tolerance / 64","Late / 80","Atomic / 144","p99 ms","Jitter ms","CPU ms","Idle CPU ms","Raw µs / effect","Zero count change"]);
  const ms=t=>(t/1e6).toFixed(3);
  for(const r of c.summary)for(const a of [r.fixed,r.spread]){
   if(!match([r.label,r.role,c.core,c.suite,a.name,r.result].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),d=el(el(tr,"th",""),"details","");
   el(d,"summary",r.label+" · "+r.role);
   el(d,"p","Zero readings, primary and repeat · "+a.zeros.join(" + ")+". "+a.verified+" verified uploads.");
   for(const i of a.windows){
    const w=c.rows[i],cost=w[r.role];
    el(d,"p","Window "+i+" · round "+w.round+" · copy "+w.repeat+" · "+w.atomic+" atomic · "+w.outside+" pairs outside tolerance · "+ms(cost.cpu_ns)+" ms CPU · "+cost.cycles+" cycles");
    link(d,c.evidence+"#/windows/"+i);
   }
   [a.name,a.zeros[0]+a.zeros[1],a.at_floor,a.outside,a.missed,a.atomic,ms(a.p99_ns),ms(a.jitter_ns),ms(a.cpu_ns),ms(a.idle_ns),a.us_per_effect??"—"].forEach(v=>el(tr,"td",v));
   el(tr,"td",a.name==="fixed"?"Reference":r.zero_delta.join(" / ")+" · "+r.result);
  }
  by("count").textContent=n+" rows";return
 }else if(page===36){
  by("intro").textContent="Direction runs from client to server. Go 3.6.0 appears only in the 12 go-coap rows. The result filter applies only to the original schedule. Later Go tests and the separate provider have their own evidence. A dash means no matching supplement.";
  const g=data.plgd;
  const more=el(by("note"),"details","");
  el(more,"summary","Versions, workload and comparison limits");
  el(more,"p",Object.entries(data.versions).map(([k,v])=>k+" "+v).join(" · "));
  el(more,"p","plgd "+g.policy.commit+" · "+g.policy.expected+" "+g.policy.limits);
  el(more,"p","Upstream package tests · "+g.policy.vectors.limits+" "+data.plgd_python.policy.limits);
  el(more,"p","Separate role fixture · "+data.plgd_roles.policy.oracle+" "+data.plgd_roles.policy.limits);
  el(more,"p","Aquilliam v1.0.2 is a separate provider. Its UDP fixture uses the Go 3.6.0 codec. C.1 checks are package tests. Q-Block entries list each flow and peer separately. Repeated C and Go controls are labeled by validation commit. No CPU or memory ranking follows.");
  header(["Case and role","Original schedule","Native Go "+g.policy.version,"Separate provider"]);
  for(const x of versionRows()){
   const {r,native,other}=x;
   if(f!=="All"&&r.status!==f)continue;
   const tags=[...native,...other].flatMap(v=>[v.label,v.suite,v.core,v.status,v.evidence]);
   const versions=[data.versions[r.actor],data.versions[r.server],native.length?g.policy.version:"",other.length?"Aquilliam v1.0.2":""];
   if(!match([r.case,r.role,x.who,x.topic,r.status,...versions,...tags].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   const name=el(tr,"th",x.topic+" · "+x.who);name.setAttribute("scope","row");
   const b=el(el(tr,"td",""),"button",r.status,style(r.status));b.onclick=()=>detail(r);
   revisionCell(tr,native);revisionCell(tr,other);
  }
  by("count").textContent=n+" rows";return
 }else if(page===35){
  const batches=[data.uploads.reuse,data.uploads.limit,data.uploads.recovery];
  by("intro").textContent="Block1 · 1 KiB in 64 B blocks on Windows loopback · 36 uploads per arm. Separate checks cover both arrival orders. The latest comparison tests the Size1 recommendation on a 4,160-byte body against a known 4,096-byte limit.";
  by("note").textContent=batches[0].limits+" "+batches[0].policy.interpretation+" The next sender must finish with one effect in that same process. "+batches[0].policy.start_bound+" Only the first comparison of 801e306 with 61683af lacks Size1 grades. ";
  link(by("note"),"BLOCK1.md");
  header(["Server","Atomic service","Confirmed / 36","Atomic / 36","Late groups / 20","Refusal policy","Code","Refused starts¹","Block1 echoed¹","Port reuse","Overflow","Size1 bytes","Limit verdict","After overflow","Last reply"]);
  for(const r of batches){
  const pair=r.cores.old.slice(0,7)+" → "+r.cores.new.slice(0,7);
  for(const row of r.rows){
   if(!match([pair,r.suite,row.label,row.actor,row.handling,row.reuse,row.service,row.overflow?.limit_status,row.overflow?.post_status,...row.codes].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),title=el(tr,"th","");title.setAttribute("scope","row");
   el(title,"small",pair);
   const d=el(title,"details","");el(d,"summary",row.label);
   el(d,"p","Validation "+r.suite);
   el(d,"p","¹ Includes first-block refusals from both the service and separate return trials. The return check grades effect counts separately from atomic M signaling.");
   for(const t of row.returned)el(d,"p","Sender "+t.first+" began · sender "+t.second+" got "+t.contender+" · effects "+t.counts.join(" → ")+" · M clear "+t.m_clear);
   const over=row.overflow;
   if(over)el(d,"p","Overflow at NUM "+over.step+" · "+over.answer+" · "+over.after+" effects · echoed Block1 "+(over.errors[0]?.echoed?"yes":"no"));
   if(over?.post)el(d,"p","Next sender started "+(over.from_refusal_ns/1e6).toFixed(4)+" ms after refusal and "+(over.from_counter_ns/1e6).toFixed(4)+" ms after the counter. Final count "+over.final+".");
   for(const k of [...row.work.map(w=>w.index),row.return_index,...(over?[over.index]:[])])link(d,r.file+"#/windows/"+k);
   for(const v of [row.service,row.confirmed,row.atomic,row.missed,row.handling,row.codes.join(" ")||"—",row.rejected,row.echoed,row.reuse,over?.verdict||"—",over?.limit_status?(over.observed??"Absent"):"—",over?.limit_status||"—",over?.post_status||"—",over?.post?.at(-1)||"—"])el(tr,"td",v,style(v))
  }
  }
  by("count").textContent=n+" rows";return
 }else if(page===34){
  const a=data.uploads;
  if(!by("blockBars").hidden)timingBars(a.runs.find(run=>run.name==="recovered"));
  by("intro").textContent=a.scope;
  by("note").textContent="Coaptic 472b188 · "+a.runs.find(run=>run.name==="recovered").contrast.text+" "+a.limits+" ";
  link(by("note"),"BLOCK1.md");
  header(["Campaign and server","Atomic profile","Confirmed / offered","Atomic / offered","Refused","M clear","Late groups","p50 / p99 ms","Jitter ms","Effects/s","Server / driver CPU µs per effect","App B"]);
  for(const run of [...a.runs].reverse())for(const r of run.summary){
   if(!match([run.name,run.suite,run.core,r.label,r.status,...Object.keys(r.codes)].join(" ")))continue;
   const tr=el(by("rows"),"tr","");n++;
   const title=el(tr,"th","");title.setAttribute("scope","row");
   const d=el(title,"details","");el(d,"summary",run.name+" · "+r.label);
   el(d,"p","Suite "+run.suite+" · Coaptic "+run.core);
   el(d,"p","Requests "+r.requests+" · "+(Object.keys(r.codes).length?JSON.stringify(r.codes):"no refusals"));
   for(const [role,stats] of Object.entries(r.cpu)){
    el(d,"p",role+" · "+stats.zero+" zero CPU windows · range "+(stats.min_ns/1e6).toFixed(2)+"–"+(stats.max_ns/1e6).toFixed(2)+" ms · "+stats.cycles+" cycles")
   }
   for(const i of r.indices){
    const w=run.rows[i];
    el(d,"p","Window "+i+" · "+w.confirmed+" effects · "+w.atomic+" atomic · "+w.requests+" requests · "+w.missed+" late groups · worst "+(Math.max(...w.delays)/1e6).toFixed(3)+" ms");
    link(d,run.evidence+"#/windows/"+i)
   }
   el(tr,"td",r.status,style(r.status));
   [r.confirmed+" / "+r.planned,r.atomic+" / "+r.planned,r.refused,r.m_clear,r.missed+" / "+r.groups,(r.p50_ns/1e6).toFixed(2)+" / "+(r.p99_ns/1e6).toFixed(2),
    (r.jitter_ns/1e6).toFixed(2),r.per_second,r.cpu.server.us_per_effect+" / "+r.cpu.driver.us_per_effect,r.app??"—"].forEach(v=>el(tr,"td",v));
  }
  by("count").textContent=n+" rows";return
 }else if(page===33){
  const c=data.comparison,block=data.current_blocks;
  by("intro").textContent="Block2 downloads · Windows loopback · unprotected · two clients · 1 KiB bodies · 64 B blocks · 127 pairs/s. Six windows offered 18,288 downloads per server. The deadline was the next release, about 7.87 ms.";
  const scope=el(by("note"),"details","");el(scope,"summary","Comparison rules and limits");el(scope,"p",c.scope+" "+c.limits);
  link(scope,"SAME-BUILDS.md");link(scope,"COMMON-392.md");link(scope,"CURRENT-BLOCK2.md");
  const box=by("blockBars");box.hidden=false;
  const barhead=el(box,"div","","lead");
  ["Server build","All scheduled work","On time","Late","Unverified"].forEach(t=>el(barhead,"span",t));
  for(const r of c.rows){
   const t=block.rows.find(x=>x.actor===r.actor);
   if(!match([r.actor,t.label,r.sha256].join(" ")))continue;
   const line=el(box,"div","","lead");
   el(line,"span",t.label);
   const bar=el(line,"div","","bar");
   const on=t.verified-t.late+t.partial_prefix-t.prefix_late;
   const amounts=[on,t.late+t.prefix_late,t.unverified];
   for(const count of amounts)el(bar,"i","").style.width=(100*count/t.planned)+"%";
   const text=t.label+" · "+on+" on time, "+amounts[1]+" late, "+t.unverified+" unverified. Includes "+t.partial_prefix+" confirmed in interrupted windows ("+t.prefix_late+" late).";
   bar.title=text;bar.setAttribute("aria-label",text);bar.setAttribute("role","img");bar.tabIndex=0;
   for(const count of amounts)el(line,"span",count.toLocaleString("en-US"));
  }
  const leg=el(box,"div","","legend");
  ["On time","Late","Unverified"].forEach((l,i)=>{const group=el(leg,"span","");const b=el(group,"b","");if(i<2)b.style.background="var(--chart-"+[1,3][i]+")";el(group,"span",l)});
  el(box,"p","All 4,124 aiocoap downloads verified before interruption were late and count in Late. The repeat uses the identical Coaptic binary. No CPU ranking.","dim");
  el(box,"h3","Protocol coverage and full-window measurements");
  el(box,"p","Counts show passes over scheduled cases. Open a build for its fingerprint. Scroll across for p99 and CPU ranges. The Block1 tabs use separate builds.","dim");
  header(["Server build","Client","Server","Pairs","Full / 6","Verified","Late","Prefix (late)","Unverified","Scheduled p99 ms","Server CPU µs","Driver CPU µs","Coaptic CPU vs peer"]);
  for(const r of c.rows){
   const t=block.rows.find(x=>x.actor===r.actor);
   if(!match([r.actor,t.label,r.sha256].join(" ")))continue;
   n++;
   const tr=el(by("rows"),"tr","");
   const title=el(tr,"th","");title.setAttribute("scope","row");
   const d=el(title,"details","");el(d,"summary",t.label);
   el(d,"code",r.sha256);el(d,"p",t.reason||"Identical image control");
   for(const k of ["client","server","pair"]){
    const td=el(tr,"td",""),s=r.counts[k];
    if(!s){td.textContent="—";continue}
    el(td,"b",(s.PASS||0)+" / "+Object.values(s).reduce((a,b)=>a+b,0));
    for(const status of ["FAIL","BLOCKED","NOT TESTED"]){
     if(s[status])el(td,"div",s[status]+" "+status,style(status));
    }
   }
   for(const v of [t.complete,t.verified,t.late,t.partial_prefix+" ("+t.prefix_late+")",t.unverified])el(tr,"td",v);
   for(const k of ["scheduled","cpu","driver"]){
    const [v,a,b]=t[k].map(x=>(x/(k==="scheduled"?1e6:1)).toFixed(2));
    const td=el(tr,"td",v);el(td,"div","["+a+", "+b+"]","dim");
   }
   el(tr,"td",t.direction==="control"?"Control":"Coaptic "+t.direction);
  }
  by("count").textContent=n+" rows";return
 }
 if(page===32){
  const m=data.refresh,groups=new Map(),tally={};
  by("intro").textContent=m.policy.scope+" Validation "+m.source.slice(0,8)+" · Coaptic "+m.inputs.core.slice(0,8)+".";
  by("note").textContent=m.policy.limits+" The client initiates pair rows. Retry timing is a recorded interval. No packet timestamps. ";
  link(by("note"),"COMMON-392.md");link(by("note"),"CURRENT-BLOCK2.md");
  for(const r of m.rows){
   if(!match([r.case,r.role,r.actor,r.server,r.reason,r.loss||"",m.rules[r.case].expect].join(" "))||(f!=="All"&&r.status!==f))continue;
   const key=r.case+" · "+r.role;if(!groups.has(key))groups.set(key,[]);
   groups.get(key).push(r);tally[r.status]=(tally[r.status]||0)+1;n++;
  }
  header(["Case and role",...peers.map(a=>a+" "+m.inputs.versions[a])]);
  for(const [key,group] of groups){
   const tr=el(by("rows"),"tr","");el(tr,"th",key).setAttribute("scope","row");
   for(const peer of peers){
    const td=el(tr,"td","");
    for(const r of group.filter(r=>r.actor===peer)){
     const d=el(td,"details",""),rule=m.rules[r.case];
     el(d,"summary",(r.server?"→ "+r.server+"  ":"")+r.status,style(r.status));
     el(d,"p",rule.level+" · RFC "+[rule.rfc,...(rule.also||[])].join(", "));
     el(d,"p",rule.expect);el(d,"p",r.reason);
     if(r.status==="BLOCKED" && r.actor==="aiocoap" && r.case==="S-OSCORE-KAT"){
      el(d,"p","Separate environment · "+m.repeat.suite.slice(0,8)+" · "+m.repeat[r.role]+" with pinned dependencies.");
      link(d,m.repeat.evidence);
     }
     if(r.datagrams)el(d,"p",r.datagrams+" observed datagrams including relay forwards.");
     if(r.loss)el(d,"p","Fault "+r.loss+(r.retry_ms?" · "+r.retry_ms+" ms retry":""));
     if(r.blocks)el(d,"p",r.blocks+" blocks");
     link(d,r.evidence);
    }
   }
  }
  by("count").textContent=n+" cells · "+Object.entries(tally).map(([s,c])=>c+" "+s).join(" · ");return
 }
 if(page<=1){
  by("intro").textContent="Each column is the endpoint under test or the initiating client. Each directed result names its server. A past failure remains visible. Partial includes mixed configurations. A blank cell has no matching selection.";
  by("note").textContent="Observe uses different cancellation modes. Q-Block roles share one transfer per direction. The 30-minute server soaks used an earlier core. Capabilities are listed separately in Trial details. Discovery allows ignored unicast queries. Only filtered responses demonstrate support.";
  if(page===0){
   by("note").textContent+=" Five-server timing links match the case, stack and server role in three unprotected campaigns. Client and pair results never inherit server cost. Separate builds and different timing definitions apply. No link means no match in these three campaigns. Open a verdict for sourced claims and evidence.";
  }
  const groups=new Map(),tally={};
  for(const r of data.rows){
   if(page===0&&cost!=="All cases"&&Boolean(related(r).length)!==(cost==="With timing"))continue;
   const chosen=matchAssignment(r,q,match,[r.case,r.role,r.actor,r.server,r.requirement,queryMode(r)].join(" "));
   if(r.scheduled!==(page===0)||!chosen||(f!=="All"&&r.status!==f))continue;
   const key=r.case+" · "+r.role;if(!groups.has(key))groups.set(key,[]);
   groups.get(key).push(r);tally[r.status]=(tally[r.status]||0)+1;n++;
  }
  header(["Case and role",...peers.map(a=>a+" "+data.versions[a])]);
  for(const [key,rows] of groups){
   const tr=el(by("rows"),"tr","");el(tr,"td",key);
   for(const peer of peers){
    const td=el(tr,"td","");for(const r of rows.filter(r=>r.actor===peer)){
     const suffix=queryMode(r);
     const btn=el(td,"button",(r.server?"→ "+r.server+"  ":"")+r.status+suffix,style(r.status));btn.onclick=()=>detail(r);
     if(page===0)for(const series of related(r))profileLink(td,r,series);
    }
   }
  }
  by("count").textContent=n+" cells · "+Object.entries(tally).map(([s,c])=>c+" "+s).join(" · ");return
 }
 if(page<=3){
  const c=data.timing[page-2];by("intro").textContent=c.policy.procedure+" Coaptic "+c.core.slice(0,9)+", baseline "+c.previous.slice(0,9)+". Repeat is the identical Coaptic binary.";
  by("note").textContent="Medians of complete windows. CPU is inconclusive. Zero ticks can hide real work. Service includes driver checks. Scheduled time includes dispatch delay. Verified and late cover complete windows. Prefix counts verified deliveries from interrupted windows separately.";
  header(["Server","Windows","Verified","Prefix","Per s","Missed / timed","Scheduled p50 / p99 ms","Service p99 ms","Jitter ms","At CPU floor¹","Raw CPU µs / body","kcycles / body","Private KiB","Peak working set KiB"]);
  for(const [k,r] of Object.entries(c.totals)){
   if(!match(r.label))continue;n++;const tr=el(by("rows"),"tr","");const ms=t=>(t/1000).toFixed(3);
   [r.label,r.complete+"/7",r.counted,r.prefix,r.throughput.toFixed(1),r.missed+" / "+r.counted,ms(r.p50_us)+" / "+ms(r.p99_us),ms(r.service_p99_us),ms(r.jitter_us),r.above_floor+" / "+r.complete,r.cpu_us.toFixed(1),(r.cycles/1000).toFixed(1),r.private/1024,r.peak/1024].forEach(v=>el(tr,"td",v))
  }
  by("note").textContent+=" ¹ Windows with ≥20 server CPU ticks. Private and working set overlap.";
 }else if(page===4){
  const previous=data.plug_current,recovery=data.plug_recovery,compact=data.plug_q,win=data.plug_window,plug=data.plug_meta,prior=data.candidate,old=data.plugtest;
  by("intro").textContent="CoAP#4 · Coaptic "+plug.core.slice(0,9)+" · "+plug.counts.enginePassed+" grouped Engine scenarios passed · "+plug.counts.appPass+" App directions passed · "+plug.counts.appSkip+" skipped · "+plug.counts.appFail+" failed.";
  by("note").textContent=plug.limits+" The 29 6LoWPAN fixtures remain untested. ";
  const tally=el(by("note"),"details","");tally.open=true;
  el(tally,"summary","CoAP#4 · 59 scenarios by role · excludes 29 untested 6LoWPAN scenarios");
  const totals=el(tally,"table",""),labels=el(totals,"tr","");
  const kinds=["PASS","FAIL","NOT TESTED","NOT APPLICABLE","PARTIAL"];
  for(const word of ["Role",...kinds])el(labels,"th",word).setAttribute("scope","col");
  for(const item of plug.breakdown){
   const tr=el(totals,"tr","");el(tr,"th",item.name).setAttribute("scope","row");
   for(const word of kinds)el(tr,"td",item.counts[word]);
  }
  el(tally,"p","Outgoing Q-Block guard · "+plug.guard+" · one regression outside the TD counts. Result filters keep scenarios with at least one matching role. Totals show the whole run.");
  const audit=data.plug_observe,box=el(by("note"),"details","");
  el(box,"summary","Independent Observe checks · "+audit.rows.length+" captures · "+audit.rows.reduce((n,r)=>n+r.records,0)+" records · "+audit.rows.reduce((n,r)=>n+r.datagrams,0)+" datagrams");
  for(const key of ["scope","procedure","expected","limits"])el(box,"p",audit.policy[key]);
  el(box,"p","RFC "+audit.policy.rfc.join(", RFC ")+" · "+audit.policy.oracle);
  const grid=el(box,"table",""),row=el(grid,"tr","");
  for(const h of ["Coaptic","Case","Client","Records","Datagrams","Notifications","ACKs","Readbacks","Evidence"])el(row,"th",h).setAttribute("scope","col");
  for(const t of audit.rows){
   const tr=el(grid,"tr","");el(tr,"th",t.core.slice(0,7)).setAttribute("scope","row");
   for(const value of [t.case,t.client,t.records,t.datagrams,t.notifications,t.acks,t.readbacks])el(tr,"td",value);
   const entry=el(el(tr,"td",""),"details","");
   el(entry,"summary",t.status,style(t.status));link(entry,t.evidence);el(entry,"code",t.sha256);
  }
  for(const run of [plug,win,compact,recovery]){
   const latest=el(by("note"),"details","");
   el(latest,"summary",run.core.slice(0,7)+" · "+run.tests.engine.passed+" Engine and "+run.tests.app.passed+" App tests passed in the full run · "+Object.keys(run.differences).length+" TD rows changed from "+run.previous.slice(0,7));
   el(latest,"p","Collector "+run.collector+" · Suite "+run.suite+" · Coaptic "+run.core);
   for(const role of Object.values(run.tests))for(const error of role.failed)el(latest,"p","FAIL · "+error,"fail");
   for(const r of run.policies)el(latest,"p",r.cipher+" / "+r.status+" / "+r.mutations+" altered observations rejected");
   link(latest,run.evidence+"#/run/jobs/engine");link(latest,run.evidence+"#/run/jobs/app");
   link(latest,run.evidence+"#/run/record_policy");
  }
  const checks=el(by("note"),"details","");
  el(checks,"summary","Earlier "+previous.core.slice(0,7)+" · "+previous.tests.engine.passed+" Engine tests passed, "+previous.tests.app.passed+" App tests passed, "+previous.tests.app.failed.length+" setup failures. One focused rerun passed both tests.");
  for(const r of previous.policies)el(checks,"p",r.cipher+" / "+r.status+" / "+r.mutations+" altered observations rejected");
  el(checks,"p","TD_COAP_DTLS_02 stays skipped. Each earlier full App invocation exited "+previous.tests.app.exit+".");
  link(checks,previous.diagnostic);link(checks,previous.retry);
  link(by("note"),previous.evidence+"#/jobs/app");link(by("note"),prior.evidence+"#/receipt/jobs/app");link(by("note"),"../results.json#/replay_plug");
    const fresh=data.uploads.checks,log=el(by("note"),"details","");
    el(log,"summary","Engine and fixed storage · "+fresh.core.slice(0,7)+" · "+fresh.jobs.map(j=>j.name+" "+j.passed).join(" / "));
    el(log,"p",fresh.limits);link(log,fresh.evidence);
    for(const j of fresh.jobs)el(log,"p",j.name+" · "+j.tests.join(", "));
    for(const cmd of fresh.commands)el(log,"p",cmd);
    header(["ID","Objective","Engine",...previous.pairs]);
  for(const [i,r] of previous.rows.entries()){
   const recovered=recovery.differences[r.id]||r.cells,receipt=compact.differences[r.id]||recovered,windowCells=win.differences[r.id]||receipt,current=plug.differences[r.id]||windowCells;
   if(!match([r.id,r.objective,r.group,r.reference].join(" "))||(f!=="All"&&!current.some(a=>a[0]===f)))continue;
   n++;const tr=el(by("rows"),"tr","");el(tr,"td",r.id);
   const cell=el(tr,"td",r.objective);el(cell,"small",r.reference+" · "+r.path+" line "+r.line);
   for(const [k,[s,reason]] of current.entries()){
    const d=el(el(tr,"td",""),"details","");el(d,"summary",s,style(s));
    if(reason)el(d,"p",reason);
    el(d,"small",win.core.slice(0,7)+" / "+windowCells[k].join(" "));
    el(d,"small",compact.core.slice(0,7)+" / "+receipt[k].join(" "));
    el(d,"small",recovery.core.slice(0,7)+" / "+recovered[k].join(" "));
    for(const prev of [previous,prior,old])el(d,"small",prev.core.slice(0,7)+" / "+prev.rows[i].cells[k].join(" "));
   }
  }
 }else if(page===6){
  by("intro").textContent="Sourced claims and build findings only. See Release for actual wire results. The original catalog points to its own revisions, including an older Coaptic snapshot.";
  const e=data.errata, menu=el(by("note"),"details","");
  el(menu,"summary",e.scope.length+" RFCs · "+e.items.length+" errata · "+e.counts.Verified+" verified · "+e.checked.slice(0,10)+" UTC");
  el(menu,"p","Correction status gives no implementation credit. "+e.scope.join(", "));
  link(menu,e.evidence);
  for(const x of e.items){
   const entry=el(menu,"p",x["doc-id"]+" §"+x.section+" · "+x.errata_status_code+" · ");
   const ref=el(entry,"a","EID "+x.errata_id);
   ref.href=x.url;
   el(entry,"span"," · "+x.effect);
  }
  header(["Standard",...peers.map(p=>p+" "+data.versions[p])]);
  el(by("note"),"p","Column versions identify the original endpoint builds. The CoAP#4 App uses coap-rs 0.28.1. Catalog entries can describe other revisions.");
  const native=el(by("note"),"button","Go 3.9.2 · observed RFC 9177 and RFC 8613 exchanges");
  native.onclick=()=>by("nav").children[24].onclick();
  for(const name of new Set(Object.values(data.claims).flatMap(a=>Object.keys(a.coverage)))){
   if(!match([name,JSON.stringify(data.build_notes[name]),...peers.map(p=>p+" "+data.versions[p]+" "+JSON.stringify(data.claims[p].coverage[name]||""))].join(" ")))continue;
   const tr=el(by("rows"),"tr","");el(tr,"td",name);n++;
   for(const p of peers){
    const a=data.claims[p],v=a.coverage[name],td=el(tr,"td","");
    if(data.build_notes[name])el(td,"b",data.build_notes[name][p]);
    if(!v){el(td,"div","No catalog entry","dim");continue}
    const d=el(td,"details","");el(d,"summary",v.state);el(d,"p",v.note);el(d,"small",v.source||a.source)
   }
  }
 }else if(page===7){
  by("intro").textContent="Independent method 3 with libedhoc. Candidate means e07fcad in this archive. See First protected PUT for f90a27c. Host restarts cover process recovery only.";
  header(["Campaign","ID","Coaptic","libedhoc","Inputs","Grade","Evidence"]);
  for(const r of data.libedhoc){if(!match([r.campaign,r.id,r.source,r.peer,r.status,JSON.stringify(r.inputs)].join(" ")))continue;n++;
   const tr=el(by("rows"),"tr","");[r.campaign,r.id,r.source.slice(0,9),r.peer.slice(0,9),JSON.stringify(r.inputs),r.status].forEach(v=>el(tr,"td",v));
   link(el(tr,"td",""),r.evidence)}
 }else if(page===8){
  by("intro").textContent="Duplicate cache experiment · whole App bytes on Windows x64, "+data.memory_builds.base.slice(0,9)+" to "+data.memory_builds.candidate.slice(0,9)+". Two occupancy settings share the same 256-entry capacity. Open Block2 memory for the separate constrained transfer measurements.";
  header(["Capacity","Live","Baseline B","Candidate B","Saved B"]);
  for(const r of data.memory){if(!match(Object.values(r).join(" ")))continue;n++;const tr=el(by("rows"),"tr","");Object.values(r).forEach(v=>el(tr,"td",v))}
 }else if(page===9){
  by("intro").textContent="Windows PC to ESP32 libcoap on the same Ethernet LAN. Unprotected. Direct reads exclude identity checks and large replies include ETag. Relayed reads include an identity row, omit ETag and include a requested 1 ms client wait.";
  by("note").textContent="Median and nearest-rank p95 of client elapsed time. The clients, ACK schedules, metadata and monitoring rates differ. No speed ranking. Expand each client for sources and device readings. Proxy monitoring covers three devices.";
  header(["Client / scope","Path","Reply","Body B","Verified","Median ms","p95 ms","Max ms","CoAP"]);
  for(const r of data.lan)for(const x of r.reads){
   if(!match([r.id,r.client,r.core,x.path,x.mode,x.body].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),d=el(el(tr,"td",""),"details",""),v=r.resources;
   el(d,"summary",r.client);el(d,"p",r.id+" ? "+r.expected);el(d,"p",r.timing+" "+r.limits);
   el(d,"p","Device 8-bit heap free at readiness "+v.heap_ready+" B, minimum reported at cleanup "+v.heap_min+" B. Task stack reserved "+v.stack_reserved+" B and minimum free "+v.stack_free+" B. Refused "+v.refused+". No summation or library memory attribution.");
   el(d,"p","Client fixture "+r.source+(r.core?" ? Coaptic "+r.core:"")+" ? Server "+r.server_source);
   link(d,r.evidence);
   [x.path,x.mode,x.body,x.count,x.median_ms,x.p95_ms,x.max_ms].forEach(v=>el(tr,"td",v));
   el(tr,"td",r.status,style(r.status));
  }
 }else if(page===30){
  const g=data.pins;
  by("intro").textContent="Withheld · "+g.before.slice(0,7)+" → "+g.after.slice(0,7)+" · same baseline client · validation "+g.suite.slice(0,7)+". Inline check "+g.status+". Qualification "+g.qualification+". Server file "+g.server_bytes.join(" → ")+" B.";
  by("note").textContent="One ordered pair per row on Windows. Positive deltas mean higher cost. Server process readings overlap and are separate from the App. Only allocated Service changed inline size. ";
  link(by("note"),"TABLE-PINS.md");
  header(["Profile · security","Server mode","App B","Change B","Pool B","Future B","Working set KiB","Change KiB","Private KiB","Change KiB","Median µs","Change µs"]);
  for(const r of g.rows){
   if(!match([r.profile,r.security,r.kind,r.size,"C"+r.concurrency].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   const details=el(el(tr,"td",""),"details","");
   el(details,"summary",r.profile+" · "+r.security);
   el(details,"p","Each run verified "+r.completed+" objects × "+r.size+" bytes with "+r.concurrency+" client Call(s). Separate representation heap "+r.representation+" B.");
   for(const path of r.evidence)link(details,path);
   el(tr,"td",r.kind);
   function pair(a,scale,digits){
    el(tr,"td",a.map(v=>(v/scale).toFixed(digits)).join(" → "));
    const d=(a[1]-a[0])/scale;
    el(tr,"td",(d>0?"+":"")+d.toFixed(digits));
   }
   pair(r.inline,1,0);
   el(tr,"td",r.pool);el(tr,"td",r.future??"—");
   pair(r.rss,1024,0);pair(r.private,1024,0);pair(r.median_ns,1000,2);
  }
 }else if(page===29){
  const g=data.development;
  by("intro").textContent="Coaptic "+g.core.slice(0,9)+" · validation "+g.suite.slice(0,9)+" · "+g.seconds.toFixed(3)+" s prepared run. "+g.scope;
  by("note").textContent=g.memory+" CPU counts are unresolved. Separate sync-only controls include nine reliability phases, two Observe lifecycles and six core probes. ";
  link(by("note"),"FIXED-PROFILES.md");
  header(["Profile · security","Execution","Bytes","Peak calls","Verified","Median µs","Maximum µs","Client / server ticks","Server App inline B","Server pool heap B","Server App subtotal B","Separate future B","Representation heap B","Core probe"]);
  for(const r of g.rows){
   if(!match([r.profile,r.security,r.kind,r.size,r.core,"C"+r.concurrency].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   const details=el(el(tr,"td",""),"details","");
   el(details,"summary",r.profile+" · "+r.security);
   el(details,"p",r.sent+" sent · "+r.received+" received · "+r.rate.toFixed(1)+" completions/s in one short sample.");
   el(details,"p","Client bytes · App "+r.client_app+" · requested pool heap "+r.client_pool+" · verification "+r.verification+" · timing "+r.timing);
   if(r.overlap)el(details,"p",r.overlap+" completions with overlapping client Calls. Verified per endpoint "+r.per_endpoint.join(", "));
   const config=g.configuration.profiles.find(c=>c.resource_profile===r.profile);
   for(const [k,v] of Object.entries(config))el(details,"div",k+" · "+v);
   link(details,r.evidence);
   for(const v of [r.kind,r.size,r.peak,r.completed,(r.median_ns/1000).toFixed(2),(r.max_ns/1000).toFixed(2),r.client_ticks+" / "+r.server_ticks,r.app,r.pool,r.subtotal,r.future??"—",r.representation,r.core])el(tr,"td",v);
  }
 }else if(page===28 || page===31){
  const second=page===31,a=second?data.oct23:data.benchmark_archive;
  const [metric,scale,precision]=metrics[by("metric").value];
  const cols=Object.keys(a.versions);
  const groups=new Map(),stratum=by("driver").value;
  const fmt=v=>(v/scale).toFixed(precision);
  by("intro").textContent="Coaptic "+a.core.slice(0,9)+" · validation "+a.suite.slice(0,9)+". "+a.limits;
  by("note").textContent="Median [min, max] across windows with samples. Open a value for all five attempts. A dash means filtered out or unmeasured. "+a.resources+" ";
  link(by("note"),second?"OCTOBER23.md":"OCTOBER.md");
  if(second){
   el(by("note"),"p","Concurrency is configured. The archive does not establish simultaneous service. Server CPU includes driver setup and exit. Median driver wall time / timed interval by group");
   for(const [key,d] of Object.entries(a.diagnostics)){
    if(stratum==="All drivers" || stratum===a.strata[key])el(by("note"),"div",a.strata[key]+" · "+d.exposure.toFixed(2)+"× · "+d.below+" / "+d.windows+" windows under 20 ticks");
   }
  }
  for(const r of a.rows){
   const driver=a.strata[r.category];
   if(stratum!=="All drivers" && driver!==stratum)continue;
   const key=driver+" · "+r.mode.toUpperCase()+" · "+r.size+" B · C"+r.concurrency;
   if(!match([key,r.case,r.peer,r.kind,r.status,r.security,r.version].join(" ")))continue;
   if(!groups.has(key))groups.set(key,new Map());
   groups.get(key).set(r.peer.replace(/-(oscore|dtls)$/,""),r);
  }
  header(["Driver · message · size · concurrency",...cols.map(c=>c+" "+a.versions[c])]);
  for(const [key,group] of groups){
   n++;const tr=el(by("rows"),"tr","");
   el(tr,"th",key).setAttribute("scope","row");
   for(const id of cols){
    const r=group.get(id),td=el(tr,"td","");
    if(!r){td.textContent="—";continue}
    const d=el(td,"details",""),m=r[metric];
    const warning=r.failed?" · "+r.failed+" failed":r.invalid?" · "+r.invalid+" invalid":"";
    const value=metric==="done"?r.done+" / "+r.planned:metric==="cpu_ms" && (second?m[1]<312.5:m[0]===0)?fmt(m[0])+" (unresolved)":fmt(m[0]);
    el(d,"summary",value+warning,r.status==="PASS"?"":style(r.status));
    if(metric!=="done")el(td,"small","["+fmt(m[1])+", "+fmt(m[2])+"]");
    el(d,"p",r.kind+" · "+r.peer+" · "+r.security);
    if(second)el(d,"p","Original pooled p50 / p99 · "+r.pooled_us.map(v=>(v/1000).toFixed(3)).join(" / ")+" ms. Table uses median window values.");
    el(d,"p",r.original_eligible?"Original comparison included. Self-controls and codec fixtures are separate.":"Original comparison excluded · "+r.excluded_pairs+" of 5 pairs affected.");
    el(d,"p",r.done+" complete, "+r.failed+" failed, "+r.unaccounted+" unaccounted. "+r.invalid+" invalid windows.");
    for(const w of r.windows){
     const loc="Window "+w.window+" · ";
     if(w.status==="BLOCKED"){el(d,"p",loc+"invalid sample · "+w.unaccounted+" unaccounted");continue}
     if(second)el(d,"small","Raw line "+w.line+" · driver "+(w.driver_wall*1000).toFixed(2)+" ms · timed "+(w.elapsed_ns/1e6).toFixed(2)+" ms"+(w.echo?" · readiness Echo":""));
     el(d,"p",loc+w.done+" / "+w.planned+" · "+w.rate.toFixed(1)+"/s · p50 "+(w.p50/1e6).toFixed(3)+" ms · p99 "+(w.p99/1e6).toFixed(3)+" ms · "+w.cpu_ms.toFixed(2)+" ms CPU · "+(w.private/1024).toFixed(0)+" KiB private");
    }
    el(d,"code",(second?"rankings.json#":"comparison-data.json#")+r.pointer);
    if(second)link(d,a.archive);
    link(d,a.evidence);
   }
  }
 }else if(page===27){
  const log=data.profile_history;
  by("intro").textContent=log.selectors+" selectors · "+log.rows.length+" attempts · queued run "+log.cancelled+" never executed. Selection refers to the original inventory.";
  by("note").textContent=log.limits+" See issue 115 for the unexplained exit. ";
  link(by("note"),log.inventory);
  header(["Original profile and direction","Peer","RFC","Fixture","Selected","Observation","Receipt and sources"]);
  for(const r of log.rows){
   if(!match([r.id,r.peer,r.group,r.security,r.receipt,r.actual,r.status,r.core,r.suite,"RFC "+r.rfc].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   const cell=el(tr,"td","");el(cell,"b",r.id);el(cell,"div",r.security);
   el(tr,"td",r.peer);el(tr,"td",r.rfc);el(tr,"td",r.status,style(r.status));
   el(tr,"td",r.selected?"Yes":"No");el(tr,"td",r.actual);
   const d=el(el(tr,"td",""),"details","");
   el(d,"summary",r.receipt+" · "+r.core.slice(0,9));
   el(d,"p","Coaptic "+r.core+" · validation "+r.suite);
   el(d,"p","Original /cases/"+r.case_index+" · SHA-256 "+r.sha256);link(d,r.evidence);
  }
 }else if(page===25){
  const g=data.plgd_loss;
  by("intro").textContent=g.procedure;
  by("note").textContent=g.limits+" Coaptic origin "+g.core.slice(0,7)+". RFC 7959 sections 2.2 and 2.3.";
  header(["Origin","Go client","Sender grade","Retry ms","Blocks","Complete body bytes","M set / attempts","Evidence"]);
  for(const r of g.rows){
   if(!match([r.origin,r.id,r.status,r.version,r.delivered?"delivered":"timeout"].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   el(tr,"td",r.origin);el(tr,"td",r.version);el(tr,"td",r.status,style(r.status));
   el(tr,"td",r.retry_ns===null?"None in 12.5 s":(r.retry_ns/1e6).toFixed(3));
   el(tr,"td",r.blocks+" / 16");el(tr,"td",r.useful);
   const facts=el(el(tr,"td",""),"details","");
   el(facts,"summary",r.violations+" / "+r.attempts);
   el(facts,"p","Distinct block numbers with M set "+r.flagged.join(", "));
   el(facts,"p",r.id+" / validation "+r.suite);
   link(el(tr,"td",""),r.evidence);
  }
 }else if(page===24){
  const g=goCampaigns();
  by("intro").textContent="Stock plgd/go-coap 3.9.2. Each of the "+g.runs.length+" native wire campaigns is labeled by its Coaptic commit. Only the Coaptic rows involve Coaptic. The Python comparison ran separately. Go 3.9.2 performance with separate CON responses under OSCORE is NOT TESTED. Go and libcoap controls ran in every campaign. Open any outcome to inspect the recorded operations.";
  by("note").textContent=g.limits.replace("ran both times","ran in all "+g.runs.length+" wire campaigns");
  const q64=data.q64;
  const boundary=el(by("note"),"details","");
  el(boundary,"summary","32-block Q-Block1 upload · Go 3.9.2 client · "+q64.rows.map(r=>r.server+" "+r.status).join(" · "));
  el(boundary,"p",q64.policy.case+" · "+q64.policy.applicability);
  el(boundary,"p",q64.policy.procedure+" "+q64.policy.expected);
  el(boundary,"p",q64.detail+" "+q64.policy.limits);
  const body64=el(boundary,"table",""),head64=el(body64,"tr","");
  for(const s of ["Server","Outcome","Blocks","Datagrams incl. GETs","Observed","Trace"])el(head64,"th",s).setAttribute("scope","col");
  for(const r of q64.rows){
   const tr=el(body64,"tr","");
   el(tr,"th",r.server).setAttribute("scope","row");
   el(tr,"td",r.status,style(r.status));
   for(const n of [r.blocks,r.datagrams,r.actual])el(tr,"td",n);
   link(el(tr,"td",""),r.evidence);
  }
  el(boundary,"p","Validation "+q64.suite+" · "+q64.policy.rfc.join(", "));
  el(boundary,"p","Go client SHA-256 "+q64.client);
  const downloads=data.q64_get;
  const stream=el(by("note"),"details","");
  el(stream,"summary","32-block Q-Block2 download · Go 3.9.2 client · "+downloads.rows.map(r=>r.server+" "+r.status).join(" · "));
  el(stream,"p",downloads.policy.case+" · "+downloads.policy.applicability);
  el(stream,"p",downloads.policy.procedure+" "+downloads.policy.expected);
  el(stream,"p",downloads.detail+" "+downloads.policy.limits);
  const table=el(stream,"table",""),titles=el(table,"tr","");
  for(const s of ["Server","Outcome","Response path","Blocks","Datagrams","Client B","Server B","Trace"])el(titles,"th",s).setAttribute("scope","col");
  for(const r of downloads.rows){
   const tr=el(table,"tr","");
   el(tr,"th",r.server).setAttribute("scope","row");
   el(tr,"td",r.status,style(r.status));
   for(const n of [r.mode,r.blocks,r.datagrams,r.request,r.response])el(tr,"td",n);
   link(el(tr,"td",""),r.evidence);
  }
  el(stream,"p","Validation "+downloads.suite+" · "+downloads.policy.rfc.join(", "));
  el(stream,"p","Go client SHA-256 "+downloads.client);
  const diag=data.plgd_receipt.observer;
  const control=el(by("note"),"details","");
  const format=v=>(v/1e6).toFixed(3);
  el(control,"summary","Go → libcoap · missing ACK in the 1e43e51 campaign · "+diag.late+" late ACKs in "+diag.rows.length+" follow-ups");
  el(control,"p","The original initial GET lacks a final client ACK in the trace. All three protected application results verified. Only the initial GET was repeated. Each follow-up measures two boundaries in one session.");
  for(const k of ["scope","procedure","expected","limits"])el(control,"p",diag.policy[k]);
  for(const [key,label] of [["margin","ACK before process return"],["drain","Extra observation"],["overhead","Return to relay close"]]){
   const [m,lo,hi]=diag[key].map(format);
   el(control,"p",label+" · median "+m+" ms ["+lo+", "+hi+"].");
  }
  el(control,"p","Validation "+diag.suite+" · "+diag.sha256);
  const dt=el(control,"table",""),dh=el(dt,"tr","");
  for(const s of ["Trial","ACK before return ms","Extra observation ms","Return to close ms","Receipt"])el(dh,"th",s);
  diag.rows.forEach((r,i)=>{
   const tr=el(dt,"tr","");
   el(tr,"th",i+1+" · "+r.status);
   for(const n of [r.ack_before_return_ns,r.drain_ns,r.overhead_ns])el(tr,"td",format(n));
   link(el(tr,"td",""),r.evidence);
  });
  header(["Profile","Client to server",...g.runs.map(r=>r.core.slice(0,7)),"aiocoap 0.4.16","Role fixture"]);
  for(const r of g.rows){
   if(!match([r.id,r.label,r.direction,...r.rfc,...r.results.map(v=>v.status),...g.runs.slice(0,r.results.length).map(s=>s.core)].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   const kind=el(el(tr,"td",""),"details","");
   el(kind,"summary",r.label);el(kind,"p",r.id);el(kind,"p",r.rfc.join(", "));
   el(tr,"td",r.direction);
   r.results.forEach(v=>{
    const d=el(el(tr,"td",""),"details","");
    el(d,"summary",v.status+(v.datagrams===null?"":" / "+v.datagrams+" datagrams"),v.status==="PASS"?"pass":"fail");
    el(d,"p",v.actual);
    for(const step of v.steps)el(d,"p",step.operation+" / "+step.packets+" packets / client exit "+step.client_exit);
    link(d,v.evidence);
   });
   for(let k=r.results.length;k<g.runs.length;k++)el(tr,"td","No rerun");
   el(tr,"td","");el(tr,"td","");
  }
  for(const r of data.plgd_python.rows){
   if(!match([r.id,r.direction,"OSCORE GET, PUT, GET Python 3.14.4 aiocoap 0.4.16",...data.plgd_python.policy.requirement,r.status].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   el(tr,"td","OSCORE GET, PUT, GET");el(tr,"td",r.direction);
   for(const ignored of g.runs)el(tr,"td","—");
   const d=el(el(tr,"td",""),"details","");
   el(d,"summary",r.status+" / "+r.packets+" datagrams","pass");
   el(d,"p",r.actual);el(d,"p",data.plgd_python.policy.limits);
   link(d,r.evidence);el(tr,"td","");
  }
  const roles=data.plgd_roles;
  for(const r of roles.rows){
   if(!match([r.id,r.rfc,r.label,r.role,r.suite,r.status].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   el(tr,"td",r.label);el(tr,"td",r.role);
   for(let i=0;i<g.runs.length+1;i++)el(tr,"td","—");
   revisionCell(tr,[r]);
  }
  const more=el(by("note"),"details","");
  el(more,"summary","Builds, release criteria and limits");
  el(more,"p","Separate role fixture · "+roles.policy.procedure+" "+roles.policy.oracle+" "+roles.policy.limits);
  for(const txt of [g.policy.procedure,g.policy.expected,g.policy.limits,g.policy.vectors.limits])el(more,"p",txt);
  const px=data.plgd_python;
  el(more,"p","Python 3.14.4 with aiocoap 0.4.16 / validation "+px.suite);
  for(const text of [px.policy.procedure,px.policy.expected,px.policy.limits])el(more,"p",text);
  link(more,"plgd-python.json");
  for(const r of g.runs){
   el(more,"p","Core "+r.core+" / validation "+r.suite+" / "+r.finished);
   el(more,"p","SHA-256 "+r.sha256);link(more,r.evidence);
  }
 }else if(page===23){
  by("intro").textContent="Unprotected PUT on Windows loopback. Original upload servers, Coaptic e07fcad. Suppress the final ACK at the reference receiver, replay the exact request, then upload again with a fresh identity.";
  by("note").textContent="The fixture requires the same 2.04 response and one handler call. An idempotent PUT permits relaxed duplicate handling. A valid Empty ACK misses this service target. Without the intervening GET only the cumulative count is observed. Continue M is graded separately in the atomic Block1 case.";
  header(["Server","PUT / counter probe","Retry ms","Reply","Same ACK","Effect counts","Fresh write","Continue M=0","Result"]);
  for(const r of data.rows.filter(x=>["R-PUT-RETRY","R-BLOCK1-RETRY"].includes(x.case))){
   for(const t of r.trials){
    const v=t.result;
    if(!match([r.actor,t.profile,v.duplicate_reply,t.status].join(" ")))continue;
    n++;const tr=el(by("rows"),"tr","");
    [r.actor,t.profile,(v.retry_after_ns/1e6).toFixed(2),v.duplicate_reply,v.same_ack?"Yes":"No",
     t.readings.map(i=>i===null?"?":i).join(" / "),v.recovered?"Yes":"Unconfirmed",
     r.case==="R-PUT-RETRY"?"n/a":v.continue_m_clear.length].forEach(z=>el(tr,"td",z));
    el(el(tr,"td",""),"button",t.status,style(t.status)).onclick=()=>detail({...r,trials:[t]});
   }
  }
 }else if(page===22){
  by("intro").textContent="Only C ran the CoAP server. The three proxies were monitored separately. The burst grade concerns encrypted management round trips. Inside and outside values show probe counts and median RTT in ms. Of 994 probes outside bursts, 468 were wholly within the 30 s service window. Expand each client for sampling and sources.";
  by("note").textContent="Stable window scanner snapshots showed activity, no restarts and no failure increase. Direct sampling could not isolate bursts. Reboot losses count timeouts per 40 separately sampled probes at deployment and restoration. A separate deployment identity failure is excluded. Proxy C returned to proxy-only service. Six overlapping samples cannot establish cause or Bluetooth throughput.";
  header(["Client","Proxy","Burst n / ms","Service outside bursts n / ms","All outside bursts n / ms","Service probes / total","Service scanner snapshots / total","Oldest detection s","Deploy lost","Restore lost","Burst grade"]);
  for(const r of data.lan)for(const x of r.monitoring){
   if(!match([r.id,r.client,"proxy "+x.proxy,r.proxy_status].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),cell=el(tr,"td","");
   const d=el(cell,"details","");el(d,"summary",r.client);el(d,"p",r.limits);
   el(d,"p","Full monitor median RTT "+x.during_ms+" ms. Median gap between completed probes "+x.spacing_ms+" ms. Wholly outside service "+x.outside_service+". Crossing a service boundary "+x.crossing+". The service-only comparison is descriptive.");
   link(d,r.evidence+"/capture/health");link(d,r.evidence+"/capture/transitions");
   const pair=(a,b)=>a===undefined?"n/a":a+" / "+b;
   [x.proxy,pair(x.inside,x.inside_ms),pair(x.background,x.background_ms),pair(x.outside,x.outside_ms),
    pair(x.in_service,x.probes),pair(x.service_scans,x.scans),x.max_age_s,...["deploy","restore"].map(k=>x.transitions[k].join(" / "))].forEach(v=>el(tr,"td",v));
   el(tr,"td",r.proxy_status,style(r.proxy_status))
  }
 }else if(page===11){
  const m=data.servers;
  by("intro").textContent="Earlier unprotected server profiles on Windows loopback, Coaptic "+m.core.slice(0,9)+". Five one-second rotations per row. Verified and late are totals. Other metrics are medians across windows. Expand a workload for limits and each window.";
  by("note").textContent=m.policy.limits+" CPU floor counts windows reaching "+m.minimum_ticks+" ticks for server and driver. Zero ticks can conceal real work.";
  header(["Workload","Server","Sockets","Groups/s","Verified","Late","Useful/s","Scheduled p99 ms","Service p99 ms","Jitter ms","Server CPU us/work","Driver CPU us/work","Server / driver floor","Private MiB","Peak working set MiB"]);
  for(const r of m.rows){
   const label=r.actor==="coaptic"?r.actor+" "+m.core.slice(0,7):
     m.versions[r.actor].startsWith(r.actor+" ")?m.versions[r.actor]:r.actor+" "+m.versions[r.actor];
   if(!match([r.name,r.case,label,r.limits].join(" ")))continue;
   n++;const v=r.values,tr=el(by("rows"),"tr","");
   const d=el(el(tr,"td",""),"details","");el(d,"summary",r.name);el(d,"b",r.case);el(d,"p",r.limits);
   el(d,"small","Validation "+m.suite+" / "+m.versions[r.actor]);link(d,m.source);
   for(const w of r.windows){
    const sub=el(d,"details","");el(sub,"summary","Window "+w.index);
    for(const [key,label] of Object.entries(m.metrics)){
     if(key in w)el(sub,"p",label+" "+Number(w[key].toFixed(4)));
    }
    el(sub,"p","Server ticks "+w.server_ticks+" / driver ticks "+w.driver_ticks);
   }
   const atFloor=k=>v.ticks[k].filter(t=>t>=m.minimum_ticks).length;
   const cpu=k=>{
    const raw=v[k].map(x=>x.toFixed(3)),count=atFloor(k),total=v.ticks[k].length;
    const box=el(el(tr,"td",""),"details","");
    el(box,"summary",count===total?raw[0]:"Unresolved ("+count+"/"+total+")");
    el(box,"p","Raw median "+raw[0]+" ["+raw[1]+", "+raw[2]+"] / ticks "+v.ticks[k].join(", "));
   };
   const ms=k=>(v[k][0]/1000).toFixed(3);
   [label,r.sockets,r.groups_hz,v.n[0],v.misses[0],v.hz[0].toFixed(1),ms("scheduled"),ms("p99"),ms("jitter")].forEach(x=>el(tr,"td",x));
   cpu("server_cpu");cpu("driver_cpu");
   [atFloor("server_cpu")+" / "+atFloor("driver_cpu"),v.private[0].toFixed(2),v.rss[0].toFixed(2)].forEach(x=>el(tr,"td",x))
  }
 }else if(page===12){
  by("intro").textContent="Two overlapping 30-minute runs on Windows loopback. One outstanding CON GET per client. Open a run for its verdict, evidence and all 60 epochs. Recovery requires two successful reads after each loss.";
  by("note").textContent="Limits include 100 ms ordinary, 6 s with retry, 5 ms absolute p95 drift and 8 MiB private growth. Driver and IPC time included. Run 1 sampled the Python launcher. Its counters are excluded. Run 2 verifies UDP ownership every epoch. No speed or memory ranking.";
  header(["Client and run","Grade","Verified","Late retries / drops","Longest retry s","Ordinary max ms","First → last steady p95 ms","Burst p95 ms","Recovery p95 ms","Private growth KiB","Owner checks"]);
  const ms=v=>(v/1e6).toFixed(3);
  for(const r of data.rows.filter(r=>r.case==="R-SOAK"&&r.role==="client")){
   for(const t of r.trials.filter(t=>t.metrics)){
    if(!match([r.actor,t.status,t.profile,t.reason].join(" ")))continue;
    n++;const v=t.metrics,tr=el(by("rows"),"tr","");
    const d=el(el(tr,"td",""),"details","");
    el(d,"summary",r.actor+" · "+t.profile.split(" / ")[1]);el(d,"p",t.reason);
    el(d,"small","Suite "+t.suite+(t.coaptic_core?" · Coaptic "+t.coaptic_core:""));link(d,t.evidence);
    if(v.owner_checks)el(d,"p","Largest ownership check delay "+ms(v.owner_max_slip_ns)+" ms");
    if(v.separate_launcher_peak_private)el(d,"p","Separate launcher peak "+v.separate_launcher_peak_private/1024+" KiB private");
    for(const p of v.epochs){
      const sub=el(d,"details","");el(sub,"summary","Epoch "+p.epoch+(Object.keys(p.faults).length?" · missed limit":""));
      el(sub,"p","Steady p95 "+ms(p.steady_p95_ns)+" ms · burst max "+ms(p.max_burst_ns)+" ms");
      el(sub,"p","Retry gap "+ms(p.retry_gap_ns)+" ms · total "+ms(p.retry_ns)+" ms · recovery max "+ms(p.max_recovery_ns)+" ms");
      if(p.end_private!==undefined)el(sub,"p","End private "+p.end_private/1024+" KiB");
      for(const [key,number] of Object.entries(p.faults))el(sub,"p",key+" "+number,"fail");
    }
    el(tr,"td",t.status,style(t.status));
    [v.verified,v.faults.retry_late+" / "+v.retries,(v.retry_max_ns/1e9).toFixed(4),
     ms(v.ordinary_max_ns),ms(v.first_p95_ns)+" → "+ms(v.last_p95_ns),ms(v.burst_p95_ns),ms(v.recovery_p95_ns),
     v.peak_private_growth===undefined?"Excluded":(v.peak_private_growth/1024).toFixed(1),
     v.owner_checks||"See control"].forEach(x=>el(tr,"td",x));
   }
  }
 }else if(page===18){
  by("intro").textContent="Single-block Q requests on Windows loopback. A handling pass can mean an explicit refusal. Only the transfer column credits a complete body.";
  by("note").textContent="Coaptic "+data.files["q2-server-1.json"].core.slice(0,9)+". These builds and controls are separate from the native 2,000-byte paired profile.";
  header(["Server","Fixture","Ordinary control","Handling","Transfer","Observation and evidence"]);
  for(const r of data.directed_blocks){
   if(!match([r.actor,r.profile,r.reason,r.case].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   el(tr,"td",r.actor);el(tr,"td",r.profile);
   for(const s of [r.ordinary,r.status,r.transfer])el(tr,"td",s,style(s));
   const d=el(tr,"td",r.reason+" ");link(d,r.record+".json");el(d,"small","#/"+r.pointer)
  }
 }else if(page===17){
  const s=data.protected_cpu;
  by("intro").textContent="Established OSCORE · 400 releases/s · separate CON responses · 16,000 GETs per 40 s window and 6,400 per 16 s window. A and C share the Coaptic binary. B and D share libcoap. Each campaign has its own controls and verdict. Expand a server for all eight attempts.";
  by("note").textContent="Medians [minimum, maximum] use complete windows. Late means ≥2.5 ms from scheduled release to verified completion. Positive Δ means Coaptic used more server CPU. Timing and CPU floors apply per window. Native plgd 3.9.2 OSCORE timing is NOT TESTED. The separate Go composite has different behavior. The 16 s timer control sends no network traffic. Repeat differences are observed variation, not confidence intervals.";
  header(["Startup","Bytes","Server and trials","Verified","Late","Timing eligible","Both CPUs ≥20 ticks","Useful/s","Service p99 ms","Scheduled p99 ms","Scheduled p99 minus median ms","Server µs/GET","Client µs/GET","Paired server Δ %","Coaptic CPU"]);
  const span=(v,k=1)=>v?(v[0]/k).toFixed(2)+" ["+(v[1]/k).toFixed(2)+", "+(v[2]/k).toFixed(2)+"]":"unresolved";
  const misses=v=>{
   const both=v.late_both,start=v.missed_starts-both,service=v.service_late-both;
   return "Late GETs · start only "+start+" · service only "+service+" · both "+both+
    " · sum only "+(v.scheduled_misses-both-start-service);
  };
  const windowDetail=(node,r)=>{
    const j=el(node,"details","");
    el(j,"summary","Window "+r.slot+" · "+r.arm+" · "+r.size+" B · "+r.scheduled_misses+" late");
    el(j,"p",r.completed+" verified · "+r.datagrams_each_way+" datagrams each way · "+r.missed_starts+" late starts, "+r.forced+" forced by previous completion · "+r.service_late+" service times ≥2.5 ms");
    el(j,"p","Scheduled median / p99 / maximum "+[r.scheduled_p50_ns,r.scheduled_p99_ns,r.scheduled_max_ns].map(x=>(x/1e6).toFixed(3)).join(" / ")+" ms");
    el(j,"p","Service median / p99 / maximum "+[r.service_p50_ns,r.service_p99_ns,r.service_max_ns].map(x=>(x/1e6).toFixed(3)).join(" / ")+" ms");
    el(j,"p","Client setup plus warmup "+(r.phases.client_startup_and_warmup*1000).toFixed(1)+" ms · idle "+(r.idle_ns/1e9).toFixed(3)+" s");
    for(const role of ["server","client"]){
     const e=r[role];
     el(j,"p",role+" · "+(e.cpu_ns_per_completion/1e3).toFixed(2)+" µs/GET · "+e.cycles_per_completion.toFixed(1)+" cycles/GET · "+e.ticks+" CPU ticks · "+(e.idle_cpu_ns/15625000)+" idle ticks · private "+(e.private_before/1024).toFixed(0)+" → "+(e.private_after/1024).toFixed(0)+" KiB · peak working set "+(e.peak_wset/1024).toFixed(0)+" KiB");
    }
    el(j,"p","Timing "+(r.timing_eligible?"PASS":"FAIL")+" · CPU "+(r.cpu_floor_met?"resolved":"below floor"));
    el(j,"p",misses(r));
    link(j,r.evidence);
  };
  for(const run of s.campaigns)for(const p of run.comparisons){
   for(const [kind,v] of Object.entries(p.totals)){
    if(!match([run.name,run.startup,run.suite,run.build.sources.core.commit,p.size,kind,p.direction,...p.reasons].join(" ")))continue;
    n++;const tr=el(by("rows"),"tr","");
    el(tr,"td",run.name+" · "+run.startup+" · "+run.policy.ops+" GETs/window");el(tr,"td",p.size);
    const d=el(el(tr,"td",""),"details","");
    el(d,"summary",kind+" · "+v.windows+"/8 complete");
    const rows=run.windows.filter(r=>r.size===p.size&&r.kind===kind);
    for(const f of run.failures.filter(r=>r.size===p.size&&r.kind===kind)){
     const miss=el(d,"details","");
     el(miss,"summary","Window "+f.slot+" · "+f.arm+" · "+f.status,"fail");
     el(miss,"p",f.reason);link(miss,f.evidence);
    }
    el(d,"p","Coaptic "+run.build.sources.core.commit+" / libcoap "+run.build.libcoap);
    el(d,"p","Native build "+run.build.sources.suite.commit+" / capture "+run.suite+" / Coaptic checkout "+run.observed_core);
    el(d,"p","Server cycles/GET "+span(v.server_cycles_per_completion)+" / client "+span(v.client_cycles_per_completion));
    el(d,"p",misses(v));
    el(d,"p","Each miss counted once. Which intervals reached 2.5 ms? Sum only means neither alone. Service includes the client and host runtime.");
    for(const r of rows)windowDetail(d,r);
    for(const x of [v.completed,v.scheduled_misses,v.timing+"/8",v.resolved+"/8",span(v.useful_per_second),span(v.service_p99_ns,1e6),span(v.scheduled_p99_ns,1e6),span(v.scheduled_jitter_ns,1e6),span(v.server_cpu_ns_per_completion,1e3),span(v.client_cpu_ns_per_completion,1e3)])el(tr,"td",x);
    el(tr,"td",kind==="libcoap"?"Reference":span(p.median_delta_percent));
    const why=el(el(tr,"td",""),"details","");
    el(why,"summary",p.direction);
    el(why,"p",p.reasons.join(", ")||"All gates met for this diagnostic");
    el(why,"p","Paired Δ "+span(p.median_delta_ns,1e3)+" µs · maximum repeat gap "+(p.noise_ns/1000).toFixed(2)+" µs · guard "+(p.guard_ns/1000).toFixed(2)+" µs");
    for(const a of p.rounds)el(why,"p","Round "+(a.turn+1)+" · server Δ "+(a.server.delta_ns/1e3).toFixed(2)+" µs · client Δ "+(a.client.delta_ns/1e3).toFixed(2)+" µs"+
     " · server cycles/GET Δ "+a.server.delta_cycles.toFixed(1)+" · repeats C−A / D−B "+
     [a.server.coaptic_repeat_ns,a.server.libcoap_repeat_ns].map(x=>(x/1e3).toFixed(2)).join(" / ")+" µs");
   }
  }
  const more=el(by("note"),"details","");
  el(more,"summary","Timer controls, pilot and eligibility");
  const timerStudy=el(by("note"),"details",""),study=s.catchup;
  el(timerStudy,"summary","Timer backlog · "+study.policy.case);
  el(timerStudy,"p","Lag is time since a due release. Gap is time between releases. Forced late means the previous release already reached the next deadline. No adjustment to GET timing.");
  s.campaigns[0].timers.forEach((t,i)=>{
   el(timerStudy,"p","Timer "+(i+1)+" · "+t.missed+" late · max lag "+(t.max_ns/1e6).toFixed(4)+
    " ms · max gap "+(t.max_gap_ns/1e6).toFixed(4)+" ms · "+t.already_due+" late and already due · "+
    t.forced+" forced late · longest late streak "+t.streak);
  });
  el(timerStudy,"p","Synthetic pauses · A and C always call sleep after slot zero. B and D skip expired waits. "+
   study.policy.metric+". "+study.policy.acceptance);
  study.rows.forEach((r,i)=>el(timerStudy,"p","Rotation "+(i+1)+" · A/B/C/D "+
   [..."ABCD"].map(k=>r[k].toFixed(2)).join(" / ")+" ns · always minus skip "+r.delta_ns.toFixed(2)+" ns"));
  el(timerStudy,"p",study.verdict+". Largest repeat gap "+study.guard_ns.toFixed(2)+" ns. "+study.policy.limits);
  el(timerStudy,"p",study.zeros.skip+" of 512 skip intervals and "+study.zeros.always+
   " of 512 unconditional waits read zero at 100 ns granularity. A zero reading does not imply zero work.");
  link(timerStudy,study.evidence);
  const timeline=el(by("note"),"details","");
  el(timeline,"summary","Deadline misses · 1cb9dfc by rotation");
  el(timeline,"p","Both sizes share the same timers before and after each rotation. Each timer measures 6,400 starts without sockets. Each server has 12,800 GETs per row. These controls do not assign a cause or offset misses.");
  const timeTable=el(timeline,"table",""),timeHead=el(timeTable,"tr","");
  for(const label of ["Rotation","Bytes","Window IDs","Timer before","Coaptic late","libcoap late","Timer after"])el(timeHead,"th",label).setAttribute("scope","col");
  for(const r of s.timing_context){
   const tr=el(timeTable,"tr","");
   for(const x of [r.turn,r.size,r.slots.join(", "),r.before,r.misses["coaptic-async"],r.misses.libcoap,r.after])el(tr,"td",String(x));
  }
  const components=el(by("note"),"details","");
  el(components,"summary","Matched Rust storage · 25207ac and 1cb9dfc");
  el(components,"p","All 16 client windows and eight Rust server windows per size and build agree within each profile. The App includes adapter or UDP scratch. Driver allocations, the core heap request and the future borrowing the server App are separate measurements. Runtime, allocator overhead and stack peaks remain open. No peer memory ranking.");
  const storage=el(components,"table",""),headerRow=el(storage,"tr","");
  for(const label of ["Payload B","Component","25207ac B","1cb9dfc B","Change B"])el(headerRow,"th",label).setAttribute("scope","col");
  for(const c of s.components){
   const tr=el(storage,"tr","");
   el(tr,"td",c.size);
   el(tr,"th",c.label).setAttribute("scope","row");
   for(const v of [c.before,c.after,c.change])el(tr,"td",String(v));
  }
  el(more,"p",s.campaigns[0].policy.eligible+" "+s.campaigns[0].policy.timer+" "+s.campaigns[0].policy.decision);
  for(const run of s.campaigns){
   el(more,"p",run.name+" · "+run.startup+" · "+run.suite+" · Coaptic "+run.build.sources.core.commit);
   el(more,"p",run.policy.limits);link(more,run.manifest);
   run.timers.forEach((v,i)=>{
    const e=el(more,"p","Timer "+(i+1)+" · "+v.missed+" late / 6400 · p99 "+(v.p99_ns/1e6).toFixed(3)+" ms · ");
    link(e,v.evidence);
   });
  }
  el(more,"p","Excluded pilot · "+s.pilot.suite);link(more,s.pilot.manifest);
  for(const r of s.pilot.windows)windowDetail(more,r);
  for(const wire of [s.metadata_wire,s.resolution_wire,s.candidate_wire,s.wire]){
   el(more,"p","Separate authenticated wire control · "+wire.suite+" / Coaptic "+wire.core);
   for(const r of wire.rows)el(more,"p",r.server+" · "+r.size+" B · "+r.verified_reads+" measured GETs · "+r.events+" total datagrams · "+r.bootstrap_echo_challenges+" Echo");
   el(more,"p",wire.policy.limits);link(more,wire.evidence);
  }
 }else if(page===16){
  const s=data.security_peers;
  by("intro").textContent=s.limits;
  by("note").textContent="Open a case for the build, oracle, RFC sections and evidence. Each refusal requires the specified local verdict or a verified application readback. Error delivery over CoAP remains a separate check.";
  header(["Case","Direction","Expected","Observed","Result"]);
  for(const r of s.rows){
   if(!match([r.id,r.direction,r.transport,r.procedure,r.actual,r.status,r.core,...r.rfc].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),d=el(el(tr,"td",""),"details","");
   el(d,"summary",r.id.replace("->","→"));
   for(const v of [r.profile,r.oracle,r.limits,...r.rfc,"Suite "+r.suite])el(d,"p",v);
   if(r.core)el(d,"p","Coaptic "+r.core);
   link(d,r.evidence);
   el(tr,"td",r.direction+" ("+r.transport+")");el(tr,"td",r.procedure);
   el(tr,"td",r.actual);el(tr,"td",r.status,style(r.status));
  }
 }else if(page===15){
  by("intro").textContent="Independent Go security packages · published examples. Each row links its upstream test events. These results are separate from transport, plgd and stock endpoint grades.";
  by("note").textContent=data.provider_limits;
  header(["Provider","Version","Reference","Upstream test","Result","Evidence"]);
  for(const v of data.providers){
   if(!match([v.provider,v.id,v.rfc,v.status].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   [v.provider,v.version,"RFC "+v.rfc,v.id].forEach(k=>el(tr,"td",k));
   el(tr,"td",v.status,style(v.status));const d=el(el(tr,"td",""),"details","");
   el(d,"summary","Trial and events");link(d,v.evidence);el(d,"br","");link(d,v.events);
   el(d,"p","Validation "+v.suite);
  }
 }else if(page===14 || page===26){
  const s=page===26?data.current_blocks:data.sustained;
  by("intro").textContent="Coaptic "+s.inputs.core.slice(0,7)+" on Windows loopback, unprotected UDP. Two 1 KiB downloads per release, 64 B blocks, 127 scheduled releases/s over 12 s. Windows can run longer or stop early. Unverified work includes unsent releases. Each arm has six fresh processes. Repeat runs the identical Coaptic binary. Expand a stack for counters and exact replies.";
  by("note").textContent="Median [minimum, maximum]. Paired Δ subtracts each row from Coaptic. Positive means higher Coaptic cost. CPU direction requires all rounds above the measurement floor and outside control noise, with schedule maintained. Different caching and storage prevent a product ranking."+(page===26?" Cycle differences must also agree on direction. Two implementations changed since the earlier campaign.":"");
  header(["Stack","Complete","Verified","Prefix","Late / prefix","Unverified / planned","Late / timed","Useful/s","Scheduled p99 ms","Service p99 ms","Jitter ms","At CPU floor","Server µs/body","Driver µs/body","Paired Δ µs","Paired Δ %","Paired Δ cycles %","Coaptic CPU","Interpretation"]);
  const span=(v,k=1)=>v?(v[0]/k).toFixed(2)+" ["+(v[1]/k).toFixed(2)+", "+(v[2]/k).toFixed(2)+"]":"—";
  for(const r of s.rows){
   if(!match([r.label,r.direction].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),d=el(el(tr,"td",""),"details","");
   el(d,"summary",r.label);el(d,"p",r.complete+" complete windows · "+r.partial_prefix+" additional prefix deliveries");
   el(d,"small","Suite "+s.inputs.suite.slice(0,12)+" · Coaptic "+s.inputs.core.slice(0,12));
   for(const w of s.windows.filter(w=>w.actor===r.actor)){
    const sub=el(d,"details","");el(sub,"summary","Round "+(w.round+1)+" · "+w.status);
    if(w.status==="COMPLETE"){
     el(sub,"p",w.verified+" verified · "+w.late+" late · "+w.late_starts+" late starts · "+(w.active_ns/1e9).toFixed(3)+" s · schedule "+(w.maintained?"maintained":"outside bounds"));
     el(sub,"p","Dispatch p99 "+(w.dispatch_p99_ns/1e6).toFixed(3)+" ms · scheduled p99 "+(w.p99_ns/1e6).toFixed(3)+" ms");
     for(const role of ["server","driver"]){
      const p=w[role];el(sub,"p",role+" · "+p.ticks+" ticks, "+p.idle_ticks+" idle ticks · "+(p.cpu_us).toFixed(2)+" µs/body · "+Math.round(p.cycles_each)+" cycles/body · "+p.private/1024+" KiB private · "+p.peak/1024+" KiB peak working set");
     }
    }else el(sub,"p",w.error+" · "+w.verified_prefix+" verified prefix · "+w.prefix_late+" late · "+w.prefix_stalled+" at least 200 ms from scheduled release · last observed ACK at "+(w.observed_ns/1e9).toFixed(3)+" s");
    link(sub,w.counters);el(sub,"br","");link(sub,w.trace);
   }
   [r.complete+" / 6",r.verified,r.partial_prefix,r.prefix_late+" / "+r.partial_prefix,r.unverified+" / "+r.planned,r.late+" / "+r.verified,span(r.rate),span(r.scheduled,1e6),span(r.service,1e6),span(r.jitter,1e6),r.at_floor+" / 6",span(r.cpu),span(r.driver),span(r.delta),span(r.margin),span(r.cycles),r.direction,r.reason||"See earlier campaign criteria"].forEach(v=>el(tr,"td",v));
  }
 }else if(page===13){
  by("intro").textContent="Read across each row for the tested ceiling and recovery. Open the stack for the full case history. Some stacks have separate transmit and receive trials or two server configurations.";
  by("note").textContent="Queueing, explicit refusal, byte limits and application slots measure different resources. Two waves do not bound a queue or demonstrate memory parity. A single failure keeps the combined case red.";
  header(["Stack and role","Tested boundary","Trial","Observed behavior and reuse","Evidence"]);
  for(const r of data.rows.filter(r=>r.case==="R-CAPACITY")){
   for(const t of r.trials.filter(t=>t.status!=="NOT TESTED")){
    if(!match([r.actor,r.role,t.status,t.profile,t.reason].join(" ")))continue;
    n++;const tr=el(by("rows"),"tr","");
    el(el(tr,"td",""),"button",r.actor+" · "+r.role).onclick=()=>detail(r);
    el(tr,"td",t.profile);el(tr,"td",t.status,style(t.status));el(tr,"td",t.reason);
    link(el(tr,"td",""),t.evidence);
   }
  }
 }else if(page===10){
  const s=data.gate.screening;
  by("intro").textContent="Expand a group to see each untested role or direction. Later builds and partial controls stay separate. The remaining requirements can overlap these cells. There are no approved exclusions. "+data.gate.unreached_faults.length+" scheduled fault injections also stopped before the drop.";
  by("note").textContent="Earlier server controls recorded "+s.verified+" verified and "+s.late+" late. Only "+s.at_floor.server+" of "+s.windows+" server windows reached "+s.ticks_required+" CPU ticks.";
  header(["Case or requirement","Untested or status","Missing evidence or applicability decision"]);
  const revised=versionRows();
  for(const gap of data.open){
   const pending=data.rows.filter(x=>x.scheduled&&x.status==="NOT TESTED"&&x.case===gap.case);
   if(pending.length!==gap.count)throw Error("Unmatched release gaps for "+gap.case);
   const items=[];
   for(const r of pending){
    const named=k=>k+" "+data.versions[k];
    const label=r.server?named(r.actor)+" → "+named(r.server):named(r.actor)+" · "+r.role;
    const later=revised.find(v=>v.r===r);
    const direct=["S-EDHOC","S-EDHOC-COAP"].includes(r.case)?
      data.direct.rows.filter(v=>v.release_pair[0]===r.actor&&v.release_pair[1]===r.server):[];
    const extra=[];
    if(later?.native.length)extra.push("Go 3.9.2 · "+later.native.length+" separate controls");
    if(later?.other.length)extra.push("Aquilliam · "+later.other.length+" separate controls");
    if(direct.length)extra.push("Optional coap-rs mapping · "+direct.map(t=>t.status).join(", "));
    if(!match([label,gap.case,r.requirement,r.rfc,r.obligation,...extra].join(" "))&&!match(gap.reason))continue;
    items.push({r,label,extra,later});
   }
   if(!items.length)continue;
   n++;
   const tr=el(by("rows"),"tr","");
   el(tr,"th",gap.case);el(tr,"td",items.length===gap.count?gap.count:items.length+" / "+gap.count);
   const td=el(tr,"td",gap.reason),d=el(td,"details","");
   el(d,"summary","Inspect "+items.length+" untested roles and directions");
   d.open=Boolean(q);
   for(const {r,label,extra,later} of items){
    const div=el(d,"article","");
    el(div,"button",label).onclick=()=>detail(r);
    if(extra.length)el(div,"p",extra.join(" · "));
    if(later&&(later.native.length||later.other.length)){
     const t=el(div,"table",""),head=el(t,"tr",""),body=el(t,"tr","");
     el(head,"th","Go 3.9.2");el(head,"th","Separate provider");
     revisionCell(body,later.native);revisionCell(body,later.other);
    }
   }
  }
  for(const r of data.gate.axes){if(!match([r.name,r.status,r.remaining].join(" ")))continue;n++;
   const tr=el(by("rows"),"tr","");[r.name,r.status,r.remaining].forEach(v=>el(tr,"td",v))}
 }else if(page===21){
  by("intro").textContent="Unicast discovery on Windows loopback. Select a result to inspect the build and receipt. All 20 directions delivered a full directory and three queries. Two five-request reference sequences per server. Coaptic sent its three queries twice per peer.";
  by("note").textContent="Body lengths follow full directory, exact href, prefix, shorter non-match and full directory again. Ignoring unicast queries is permitted. Only filtered responses establish filter support. Clients delivered the bytes. The observer parsed the links. The query runs used dedicated C, Go and coap-rs clients. Coaptic used different client and server revisions. The earlier server benchmark used other builds and directory sizes. These checks award no timing or CPU credit.";
  header(["Server","Reference sequence","Body bytes","Full directory by client","Query receipts by client"]);
  for(const r of data.rows.filter(x=>x.case==="P-DISCOVERY-FILTER")){
   const t=r.trials[0], full=data.rows.filter(x=>x.case==="I-DISCOVERY"&&x.server===r.actor);
   const sub=data.rows.filter(x=>x.case==="I-DISCOVERY-QUERY"&&x.server===r.actor);
   if(!match([r.actor,data.versions[r.actor],t.mode,r.status].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   const button=(td,x,label)=>{el(td,"button",label+" "+x.status,style(x.status)).onclick=()=>detail(x)};
   el(tr,"td",r.actor+" "+data.versions[r.actor]);
   button(el(tr,"td",""),r,t.mode||"Unresolved");
   el(tr,"td",t.body_bytes?t.body_bytes.join(" / "):"Unresolved");
   const td=el(tr,"td","");for(const x of full)button(td,x,x.actor);
   const queries=el(tr,"td","");
   for(const x of sub)button(queries,x,x.actor+" ("+x.trials.length+")");
  }
 }else if(page===20){
  const c=data.layout;
  by("intro").textContent="SmallDevice on Windows x64 · 1,024-byte blocks · 2,000-byte bodies · "+c.saved+" B saved per App at fixed capacities. Each row covers two runs.";
  by("note").textContent="One 2,001 B static object and one 2,000 B output are outside both Apps. Each App contains its own adapter, scratch and one reserved security context. "+c.policy.limits;
  header(["Core","Mode","Client App B","Server App B","Scoped sum B","Bodies / useful B","Sent / protected","CoAP B sent","Details"]);
  for(const r of c.rows){
   if(!match([r.core,r.mode,r.arm].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr",""),m=r.bytes;
   [r.core.slice(0,9),r.mode,m.client_app,m.server_app,m.scoped_total,r.bodies+" / "+r.useful_bytes,r.datagrams+" / "+r.protected,r.coap_bytes].forEach(v=>el(tr,"td",v));
   const d=el(el(tr,"td",""),"details","");el(d,"summary",r.status,style(r.status));
   el(d,"p",m.client_remainder+" B plus "+m.client_bound_transport_in_app+" B transport per App, including "+m.scratch_in_each_transport+" B scratch.");
   el(d,"p",c.policy.procedure);el(d,"code",JSON.stringify(c.policy.capacities));r.evidence.forEach(p=>link(d,p))
  }
 }else if(page===19){
  const c=data.candidate;
  by("intro").textContent="Host timing diagnostics · Coaptic "+c.core.slice(0,9)+". Two samples per series. Only rows labeled OSCORE use protection. Loop totals overlap individual operations.";
  by("note").textContent=c.limits+" Idle and pending work · "+c.idle.map(x=>x[0]+" "+x[1]+" ns/op").join(", ")+". ";
  link(by("note"),c.evidence);
  header(["Job","Pair","Operation","n","Min ms","Mean ms","Max ms"]);
  for(const [job,peer,op,count,stats] of c.trials){
   if(!match([job,peer,op].join(" ")))continue;
   n++;const tr=el(by("rows"),"tr","");
   [job,peer,op,count,...["min","mean","max"].map(k=>stats[k].toFixed(3))].forEach(v=>el(tr,"td",v))
  }
 }else{
  const c=data.candidate,a=c.admission,s=data.supplement_host;
  by("intro").textContent="Candidate "+c.core.slice(0,9)+" and earlier host jobs. The Windows supplement at "+s.source.slice(0,9)+" adds "+s.passed+" passing harness tests and "+s.skipped+" skips outside the strict portable set. Counts overlap previous runs. Expand a job to see skipped tests.";
  by("note").textContent="Finite admission · "+a.protected_completions_per_owner.join(" + ")+" protected completions · "+a.budget_refusals+" budget refusals. "+c.limits+" ";
  link(by("note"),c.evidence+"#/admission");
  header(["Run","Job","Exit","Passed","Failed","Skipped","Seconds","Command and evidence"]);
  for(const [label,group] of [["Candidate",c.jobs],["Recheck",[data.recheck]],["Supplement",s.jobs],["Earlier",data.host_jobs]]){
   for(const r of group){
    if(!match([label,r.name,...r.skipped,...r.failed,...Object.values(r.reasons||{})].join(" ")))continue;
    n++;const tr=el(by("rows"),"tr","");
    [label,r.name,r.exit,r.passed,r.failed.length,r.skipped.length,r.elapsed.toFixed(2)].forEach(v=>el(tr,"td",v));
    const d=el(el(tr,"td",""),"details","");
    el(d,"summary",r.blocked||"Details");el(d,"code",r.cwd+" · "+r.command);
    for(const test of r.failed)el(d,"p","FAIL · "+test);
    for(const test of r.skipped)el(d,"p","SKIP · "+test+(r.reasons?.[test]?" · "+r.reasons[test]:""));
    el(d,"small","Log SHA-256 "+r.log);
    if(label==="Recheck"){
     el(d,"p","ESPHome recheck with isolated aiocoap 0.4.16. The candidate job above failed to import that package.");
     link(d,r.evidence+"#/result")
    }else if(label==="Supplement"){
     el(d,"p",s.limits+" "+r.modules+" modules at "+s.source);
     link(d,s.evidence+"#/summary/jobs/"+r.name)
    }else link(d,label==="Candidate"?c.evidence+"#/receipt/jobs/"+r.name:"../results.json#/existing")
   }
  }
 }
 by("count").textContent=n+" rows";
}
by("status").onchange=draw;by("query").oninput=draw;draw();
</script></html>
"""
