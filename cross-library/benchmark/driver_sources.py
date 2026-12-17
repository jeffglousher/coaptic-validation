"""Match the byte layouts of the archived common driver inputs at each checkout."""
from collections import Counter
from hashlib import sha256

from network_sources import original
from replay import require
from scope_gate import seal


CAPTURES=(
    ("Common",""),
    ("Reuse","/reuse/preflight"),
    ("Adapter wait","/wait_control/preflight"),
    ("Strict recheck","/common_recheck"),
    ("Discovery","/discovery_run"),
    ("Server lifetime","/server_soak/preflight"),
    ("Candidate","/candidate_common"),
)
PATHS={name:"cross-library/benchmark/"+name for name in (
    "benchmark.py","wire.py","report.py","discovery.py","cases.json","capabilities.json")}
PATHS.update({"Cargo.lock":"cross-library/Cargo.lock",
              "CMakeLists.txt":"tools/benchmark/peers/libcoap/CMakeLists.txt",
              **{n:"tools/benchmark/peers/go/"+n for n in ("go.mod","go.sum")}})
# One-based lines that use LF in otherwise CRLF captures. Require both
# hashes, including when the same path changes encoding between checkouts.
MIXED={"wire.py":(22,*range(63,70),*range(85,118),*range(122,131),132,145,148,149,150,*range(153,159)),
       "CMakeLists.txt":tuple(range(35,43))}
GIT_SHA256={
    "0221f7ecba094d306fee37e576394b6e373e0a61b0f8d7892812839aaa22f2f5":"771e27985463bd9af22ed18f070cedbee8828f1f8b2b5fdd2b44be163cac5c16",
    "06f029fd7874d02b2e918c75ca43f3d540dd874bb67825e4c1752a5245e4d4a3":"47112338e05f7eec52fc2e3d5e17bd70bf4a5421d3bfa456f3f9d31b9bceff50",
    "09dda10ba07f20ce83bffaffc6358f74f3485f3ae2b6c4d1f486d1777a119b4b":"0b85e1b017d3c4d07487d8ddd82b78e689045909bb742d81035e60478fa71e47",
    "0cc282561f340abcce301448596c31632e024982b13560abf238fa84b209c025":"e6b4f4bd05f67e2cbed9a5cf851aee4f8592649bad6aba95552b4e7207f5e363",
    "13ce796d14e0e3315214a971e5dad2fb2179c6440c0b4682c7c80455e812e417":"8d52bf8350d1230986d1e4f7fbd590591bf26f17492d88eaad84153e6b9afadd",
    "18ccc08d3069ea0d04fdbb3fc5bcb2b1252c81582e39296f3cf75b511a64bf64":"7f7adabb85325d79cf6bd4f2d8ac0893b8cb62c9e856d4195d3cf1fe23ae222d",
    "21174601a69a85f487497bcfd5e2a344af41eb5a3f0104de859edab6df8080c7":"e9467374ad443faaea1186ef4957e6896b6bf62a7e4c7fa1e0f787057697f92e",
    "2f7003b7eaf384431c23df0a5480c5ac5a25fdd71b1b2e34a873dcd4a1fb3752":"f6f506ac60b738a1aa8858ed9e6fe4470f8a992530745c9959002539e4ac8c01",
    "3b788d8b99ec56b1c16256872edd820f0a23353973eb446bd5a350b78a93d3e9":"6eb5ce223969d5c6235021e35706f35686dd2e8c321ec1a12240c2053dab9a89",
    "4b64381e0724162abba49ea1f4759e6a4eca8ed4bb27358c1683403522213606":"e7c06b188d8fa4cba3d9541ca561d907ed7aa7b80ec040b3005d6e0b75a5620b",
    "6a8f89cf7440b80bef9f822e16305e0a1e7cab2830d443a303a6a2fda8cb6d2f":"d0f34ee99a7e958658a4390c7f455b7ae62f59daa7f54621a0d0c877fdcc5fa6",
    "6ad3cfa772df2eb26d563405030a8ac737ae126347ad8e82bcb45641ec1407aa":"3940bb433beea6a813d2287aaea6e02193bd541ea7f4c03b4e323e968ddbf6b5",
    "76fb8004e6785171e6733b1270337b83c3e48b6fdac93298e71deeed90836dab":"76fb8004e6785171e6733b1270337b83c3e48b6fdac93298e71deeed90836dab",
    "7a3450755b05070eef3989a592820d8195fcb3e561e9a542b0833234388741d5":"f00529632e3f74ac8e63033c84877f615a1df4ef437176b3268802c9bc870543",
    "8b67d3105af34a09a8786be1d0f2f38d0e3b48c462587ee5efb45aeaa9cea0c0":"0665b1250d35b640ea28f5f01888fc36c4bac7380465fad61f52668ab4f7a5a6",
    "94c7e14e9e7e8ba30d4007bce8a60391ed7b199d96a1b9fa357960147251f10d":"fa4463032a3a130d0a2db0c412653b68cce5a00e2e2a364314366eedef1ca5a7",
    "9e9f87a2e47911cb49f454e346f246611c838edfc5fca19cc3cf0c27ae96b810":"6b6edcc6c14cc6c099cb8fffbab4568f6999b10443a9e18eeebacdaf3dfa15bc",
    "b0180a0da987c56a30fa8a2d56db9410d996031094345876db3a3fb7d4d78cd4":"5b30e7f0fb1e06783830305994457364a79f3e4e8ef766ae8214adb4469d03d0",
    "d2b89d22fe04192d5a08c6cc0e518c822fe172a522defb03dc31d3408c1bdbe6":"d2b89d22fe04192d5a08c6cc0e518c822fe172a522defb03dc31d3408c1bdbe6",
    "dd1599f516ad6c2c5bfee17c281979e052c45d645411cf7f9d211593f885e098":"933f7bd6be5e8d1683a2cfc263c7a8bbc8eb86252e8e4c9d6cbbc71a3401b2a8",
    "e19b4b39e8858f3d075a51776750be3dd98bb7a8078a2669ba32bf20ef4d36de":"ca915902913c205b91a7fc145b8ec7eb67bf399eef4805d0feda5150b6479add",
    "e50946de96ff9916c467a6966d32419a5317ba4332a0d12ddf8c7972c593cb2a":"f7be626c9a225146c5f1cf10468e782f86d3edc72c70104d0460ce8c17f6d95b",
    "f5fd339d23c11dc91927cb1f023b8a3f420bfc685644bbc2d9d37b124665dcf9":"6d7adcd9ceed5c608dbd7a81d230d54b08d0a9438f520d19f0a5d7db4e928185",
}
PIN="f6ab4ced6f48dcb916aa190b93d43586c7aaf5afcda9464262859af777483407"


def layout(name,index):
    if name=="Cargo.lock":
        return "LF"
    if name=="CMakeLists.txt" or (name=="wire.py" and index<4):
        return "mixed"
    return "CRLF"


def collect(archive):
    rows=[]
    for i,(label,path) in enumerate(CAPTURES):
        run=archive
        for key in path.split("/")[1:]:
            run=run[key]
        inputs=run["input_sha256"]
        rev=run["suite_checkout"]
        wanted=PATHS.keys()-({"discovery.py"} if i<4 else set())
        require(rev["dirty"] is False and inputs.keys()==wanted,"different common driver inputs")
        for name,digest in sorted(inputs.items()):
            kind=layout(name,i)
            require(digest in GIT_SHA256,"unknown common driver receipt")
            rows.append(dict(campaign=label,suite=rev["commit"],core=run["coaptic_checkout"]["candidate_commit"],
                             recorded=run["generated_utc"],path=PATHS[name],file=name,layout=kind,
                             lf_lines=list(MIXED[name]) if kind=="mixed" else [],
                             git_sha256=GIT_SHA256[digest],capture_sha256=digest,
                             receipt="evidence/windows-20261211/results.json#"+path+"/input_sha256/"+name))
    require(seal(rows)==PIN,"different common input attribution")
    return rows


def check(row,raw):
    """Start with an unmodified Git blob. Never normalize a changed capture into a match."""
    require(b"\r" not in raw and raw.endswith(b"\n") and
            sha256(raw).hexdigest()==row["git_sha256"],"different Git input")
    mode=row["layout"]
    require(mode in ("LF","CRLF","mixed"),"unknown checkout layout")
    keep=row["lf_lines"]
    require(keep==(list(MIXED[row["file"]]) if mode=="mixed" else []),"wrong source line selection")
    if mode=="LF":
        data=raw
    else:
        data=b"".join(line+(b"\n" if i in keep else b"\r\n")
                      for i,line in enumerate(raw.split(b"\n")[:-1],1))
    require(sha256(data).hexdigest()==row["capture_sha256"],"unmatched checkout bytes")


def verify(rows):
    require(seal(rows)==PIN,"incomplete source roster")
    for row in rows:
        check(row,original(row["suite"],row["path"]))


FILE="driver-inputs.csv"
TITLE="Historical driver inputs"
ABOUT=("All 66 recorded input hashes across seven historical Windows receipts were reproduced from "
       "23 distinct Git file contents. The first four wire.py files and all seven libcoap CMake inputs "
       "have mixed line endings. Each row links the original receipt to its suite revision, path and "
       "two hashes. The line numbers in mixed rows use LF. Their other lines use CRLF. "
       "The offline comparison replays a pinned audit. Run driver_sources.py with Git history to "
       "reconstruct the bytes. These matches establish source correspondence only. They do not prove "
       "which modules were loaded, which binaries were compiled or who recorded the results.")
HEAD=["Receipt","Suite","LF","CRLF","Mixed","Total"]


def summary(rows):
    for label,_ in CAPTURES:
        cohort=[r for r in rows if r["campaign"]==label]
        counts=Counter(r["layout"] for r in cohort)
        yield [label,cohort[0]["suite"][:12],*(str(counts[k]) for k in ("LF","CRLF","mixed")),str(len(cohort))]


def render(rows,table):
    return ('<section id="driver-inputs"><h2>'+TITLE+'</h2><p><a href="'+FILE+'">'+FILE+'</a></p><p>'
            +ABOUT+'</p>'+table(HEAD,list(summary(rows)),"Source matches by captured line endings")+"</section>")


def markdown(rows):
    yield from ["","## "+TITLE,"",f"[{FILE}]({FILE})","",ABOUT,"","| "+" | ".join(HEAD)+" |","|"+"---|"*len(HEAD)]
    for row in summary(rows):
        yield "| "+" | ".join(row)+" |"


if __name__=="__main__":
    import audit_release
    data=collect(audit_release.load_archive())
    verify(data)
    print("Reconstructed",len(data),"recorded common inputs across",len(CAPTURES),"suite revisions")
