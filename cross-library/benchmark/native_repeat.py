"""Read the archived reverse-order UDP run. Never execute a saved command."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
from zipfile import ZipFile

from native_replay import checked_catalog, same
from release_inventory import replay_m_failure
from replay import replay_pass, replay_receipt, require


SCOPE = ("Separate reverse-order repeat of the clean run's UDP positions on IPv4 loopback. "
         "The reader hashed the retained files and checked saved socket and process records. "
         "Client sockets were sampled on the first request, servers at the start and end. "
         "This cannot prove continuous ownership, loaded code or capture authenticity. "
         "No new execution, performance claim or change to the register.")
IMAGES = {"coaptic": "coaptic-udp.exe", "coap-rs": "coap-rs-peer.exe",
          "go-coap": "common-coap.exe", "libcoap": "common-libcoap.exe"}
ADAPTERS = {"coaptic": "coaptic-udp/src/main.rs", "coap-rs": "coap-rs-peer/src/main.rs",
            "aiocoap": "aiocoap_peer.py"}
INPUTS = {"Cargo.lock": "cross-library/Cargo.lock", "go.mod": "tools/benchmark/peers/go/go.mod",
          "go.sum": "tools/benchmark/peers/go/go.sum", "CMakeLists.txt": "tools/benchmark/peers/libcoap/CMakeLists.txt"}
BENCH = ("cases.json", "capabilities.json", "benchmark.py", "wire.py", "discovery.py", "report.py")


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def local(root, name):
    path = root / name
    require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root.resolve()),
            "missing or redirected repeat input")
    return path


def match(path, pin):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 32 << 20,
            "unexpected build file")
    with path.open("rb") as f:
        h = sha256()
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    require(h.hexdigest() == pin, "different retained build file")
    return pin


def package(root, pin):
    """Compare wheel members in memory, without extracting or importing them."""
    path = local(root, "wheel/aiocoap-0.4.16-py3-none-any.whl")
    match(path, pin)
    with ZipFile(path) as wheel:
        files = [i for i in wheel.infolist() if i.filename.startswith("aiocoap/") and not i.is_dir()]
        names = {i.filename for i in files}
        require(len(names) == len(files) and "aiocoap/__init__.py" in names
                and sum(i.file_size for i in files) <= 8 << 20, "unexpected wheel members")
        site = root / "site"
        installed = {p.relative_to(site).as_posix() for p in (site / "aiocoap").rglob("*") if p.is_file()}
        require(installed == names, "different installed package inventory")
        for entry in files:
            name = entry.filename
            require(re.fullmatch(r"aiocoap/(?:[\w-]+/)*[\w.-]+", name) and not name.endswith("."),
                    "invalid wheel member")
            expected = sha256(wheel.read(entry)).hexdigest()
            for prefix in ("site/", "aiocoap/"):
                match(local(root, prefix + name), expected)
    return len(names)


def builds(root, python, launcher, clean, proof, plan, load):
    peers = clean["implementations"]
    require(set(peers) == set(plan["images"]) == set(IMAGES) | {"aiocoap"}, "wrong repeat roster")
    match(launcher, plan["interpreter"])
    files = {**INPUTS, **{k: "cross-library/benchmark/" + k for k in BENCH}}
    require(set(files) == set(clean["input_sha256"]), "unexpected build input inventory")
    for name, rel in files.items():
        match(local(root, "suite/" + rel), clean["input_sha256"][name])
    for name, rel in ADAPTERS.items():
        match(local(root, "suite/cross-library/peers/" + rel), peers[name]["bundled_adapter_source_sha256"])
    for name, peer in peers.items():
        path = python if name == "aiocoap" else local(root, "bin/" + IMAGES[name])
        hashes = [match(path, peer["executable_sha256"])]
        if name == "aiocoap":
            hashes.append(peer["bundled_adapter_source_sha256"])
        require(plan["images"][name] == dict(version=peer["observed_version"], files=hashes),
                "wrong repeat image or version")
    reports = {k: load(local(root, k + ".json"), proof["manifests"][k]) for k in ("rust", "libcoap", "go")}
    match(local(root, "cargo.jsonl"), reports["rust"]["log"])
    match(local(root, "cmake.log"), reports["libcoap"]["log"])
    library = match(local(root, "cbuild/libcoap/Release/coap-3.lib"), reports["libcoap"]["library"])
    modules = reports["go"]["modules"].splitlines()
    dependencies = [s.split() for s in modules if s.startswith("\tdep\tgithub.com/plgd-dev/go-coap/v3\t")]
    require(len(dependencies) == 1 and dependencies[0][2] == "v" + peers["go-coap"]["version"]
            and "\tbuild\tvcs.revision=" + proof["suite"] in modules and "\tbuild\tvcs.modified=false" in modules
            and reports["go"]["verified"] == "all modules verified", "wrong Go build")
    crates = reports["rust"]["records"]
    for name, crate in (("coaptic", "coaptic"), ("coap-rs", "coap")):
        require(crates[crate]["fresh"] is False
                and crates[crate]["package"].endswith("#" + crate + "@" + peers[name]["version"]),
                "wrong Rust dependency")
    return dict(images=plan["images"], launcher=plan["interpreter"], library=library, wheel=proof["wheel"],
                wheel_members=package(root, proof["wheel"]), inputs=clean["input_sha256"])


def owners(receipts, row, peers, case, seen):
    role = row["role"]
    expected = {"client"} if role == "client" else {"server", "end"} if role == "server" else {"client", "server", "end"}
    require(set(receipts) == expected, "wrong process census")
    if "server" in expected:
        require(same(receipts["server"], receipts["end"]), "server ownership changed")
    if role == "pair":
        require(receipts["client"]["pid"] != receipts["server"]["pid"], "paired processes share a PID")
    packets = row["observed"]["datagrams"]
    for side in sorted(expected - {"end"}):
        item = receipts[side]
        name = row[side] if role == "pair" else row["implementation"]
        peer = peers[name]
        client = side == "client"
        addresses = ("127.0.0.1", "0.0.0.0") if client else ("127.0.0.1",)
        require(item["actor"] == name and item["executable"] == peer["executable_sha256"]
                and all(type(item[k]) is int and item[k] > 0 for k in ("pid", "created", "port"))
                and item["port"] <= 65535 and item["bind"] in addresses, "wrong process identity")
        suffix = ["benchmark-get", f"127.0.0.1:{packets[0]['local_port']}", case["path"]] if client else ["benchmark-serve"]
        ports = [p["peer_port"] for p in packets if side in p["direction"].split("-")]
        require(item["argv"] == peer["command"] + suffix and ports and all(
            type(port) is int and port == item["port"] for port in ports), "wrong command or socket")
        key = item["pid"], item["created"]
        require(key not in seen, "reused process")
        seen.add(key)


def trace(row):
    packets = row["observed"]["datagrams"]
    require(packets, "missing packet evidence")
    return digest([[p[k] for k in ("local_port", "peer_port", "direction", "hex")] for p in packets])


def duration(observed, span_ns):
    # The enclosed driver rounds each monotonic interval to the nearest millisecond.
    elapsed = observed["elapsed_ms"]
    retry = observed.get("request_retry_ms", 0)
    require(type(elapsed) is int and type(retry) is int and 0 <= retry <= elapsed
            and elapsed * 1_000_000 <= span_ns + 500_000, "duration exceeds enclosing sample")


def result(row, original, case):
    for field in ("case", "client", "server", "implementation", "role"):
        require((field in row) == (field in original) and row.get(field) == original.get(field),
                "different scheduled repeat")
    loss = row["case"].endswith("-LOSS")
    if row["status"] == "PASS":
        require(row["reason"] == "Observed the declared acceptance criteria.", "wrong repeat pass")
        replay_pass(case, row)
        return "Injected" if loss else "None planned"
    require(row["status"] == "FAIL" and not {"client_exit", "client_stdout", "dropped_request",
            "request_retry_ms", "fault"} & row["observed"].keys(), "unreviewed repeat failure")
    replay_m_failure(case, row)
    return "Not reached" if loss else "None planned"


def verify(proof, rebuild, root, plan_pin, manifest_pin, python, launcher, load):
    """The caller pins the original acquisition plan and final manifest separately."""
    clean = load(local(rebuild, "common-native/results.json"), proof["results"])
    catalog = checked_catalog(clean)
    plan = load(local(root, "five-owner-plan-296.json"), plan_pin)
    require(plan["archive"] == proof["results"] and same(plan["library"], clean["coaptic_checkout"])
            and same(plan["suite"], clean["suite_checkout"]) and same(plan["attempts"], 1)
            and same(plan["seconds"], 600) and same(plan["bytes"], 8 << 20), "different repeat plan")
    match(local(root, "five-owner-296.py"), plan["driver"])
    verified = builds(rebuild, python, launcher, clean, proof, plan, load)
    peers = clean["implementations"]
    scheduled = [i for i, row in enumerate(clean["results"]) if row.get("observed", {}).get("datagrams")][::-1]
    require(len(scheduled) == 190 and same(plan["indices"], scheduled)
            and plan["controls"] == sorted(peers), "different reverse schedule")
    labels = ["control-" + name for name in sorted(peers)] + [f"{i:03d}" for i in scheduled]
    directory = root / "five-owner-296"
    manifest = load(local(root, "five-owner-296/manifest.json"), manifest_pin)
    require(manifest["plan"] == plan_pin and set(manifest["entries"]) == set(labels)
            and {p.name for p in directory.iterdir()} == {label + ".json" for label in labels} | {"manifest.json"}
            and sum(p.stat().st_size for p in directory.iterdir()) < plan["bytes"], "incomplete repeat inventory")
    challenges = {p["receipt_control"]["observed"]["challenge"] for p in peers.values()}
    traces = {trace(r["receipt_control"]) for r in peers.values()}
    traces.update(trace(clean["results"][i]) for i in scheduled)
    require(len(traces) == len(labels) and len(challenges) == len(peers), "copied original evidence")
    seen, checks, controls, bodies = set(), {}, {}, defaultdict(list)
    end = 0
    for order, label in enumerate(labels):
        sample = manifest["entries"][label]
        item = load(local(root, f"five-owner-296/{label}.json"), sample)
        require(item["label"] == label and item["plan"] == plan_pin and type(item["start"]) is type(item["end"]) is int
                and end < item["start"] < item["end"], "wrong repeat label or execution order")
        if not end:
            begin = item["start"]
        end = item["end"]
        row = item["result"]
        receipt = dict(sample=sample, ownership=digest(item["owners"]))
        if label.startswith("control-"):
            replay_receipt(row)
            nonce = row["observed"]["challenge"]
            require(nonce not in challenges, "reused receipt challenge")
            challenges.add(nonce)
            name = label[8:]
            controls[name] = receipt
            row = dict(case="P-GET", role="client", implementation=name, observed=row["observed"])
        else:
            i = int(label)
            original = clean["results"][i]
            duration(row["observed"], end - item["start"])
            loss = result(row, original, catalog[original["case"]])
            packets = row["observed"]["datagrams"]
            bare = digest([p["hex"] for p in packets])
            bodies[bare].append(i)
            prior_loss = "None planned"
            if original["case"].endswith("-LOSS"):
                prior_loss = "Injected" if original["status"] == "PASS" else "Not reached"
            checks[str(i)] = dict(receipt, order=order - len(peers) + 1, prior=original["status"], status=row["status"],
                                  prior_reason=original["reason"], prior_loss=prior_loss,
                                  reason=row["reason"], loss=loss, datagrams=len(packets), packets=bare)
        owners(item["owners"], row, peers, catalog[row["case"]], seen)
        full = trace(row)
        require(full not in traces, "copied packet and socket sequence")
        traces.add(full)
    require(len(seen) == 315 and end - begin < plan["seconds"] * 10**9, "wrong process count or duration")
    for r in checks.values():
        r["same_bytes"] = sorted(bodies[r["packets"]]) if len(bodies[r["packets"]]) > 1 else []
    return dict(scope=SCOPE, plan=plan_pin, manifest=manifest_pin, builds=verified, processes=len(seen),
                controls=controls, checks=checks, counts=dict(Counter(r["status"] for r in checks.values())))
