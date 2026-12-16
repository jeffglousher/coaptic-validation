"""Adversarial tests on the retained release inputs. Never issue network requests."""
from copy import deepcopy
import gzip
import json
import unittest
import shutil
import subprocess

import edhoc_current
import edhoc_evidence
import paced_blocks as pace
import release_progress as progress
import upload_matrix as uploads
import wire


def get(key):
    raw = (progress.ROOT/(key+".json")).read_bytes()
    return progress.pinned(key, raw)


class Protocol(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required to exercise the HTML controls")
    def test_interactive_matrix(self):
        subprocess.run([shutil.which("node"), "test_view.js", progress.ROOT/"index.html"],
                       check=True, timeout=20)

    def test_put_retry_effects(self):
        doc = get("block1-retry-1")
        retry = progress.block1_retry
        suite = progress.PINS["block1-retry-1"][1]
        retry.verify(doc,suite)
        record = json.loads((progress.ROOT/"progress.json").read_bytes())
        rows = [r for r in record["rows"] if r["case"] in retry.POLICY["cases"]]
        self.assertEqual(len(rows),10)
        seen = []
        for row in rows:
            block = row["case"] == "R-BLOCK1-RETRY"
            self.assertFalse(row["scheduled"])
            self.assertEqual(len(row["trials"]),2)
            for t in row["trials"]:
                key,ptr = t["evidence"].split("#/rows/")
                self.assertEqual(key,"block1-retry-1.json")
                seen.append(int(ptr))
                raw = doc["rows"][int(ptr)]
                self.assertEqual(raw["trial"]["name"],row["actor"])
                self.assertEqual(raw["trial"]["arm"],t["arm"])
                self.assertEqual(t["arm"].startswith("block1"),block)
                self.assertEqual(raw["verdict"],t["result"])
                self.assertEqual(t["adapter_suite"],doc["inputs"]["server_suite"])
                self.assertEqual(t["suite"],suite)
                self.assertEqual(t["coaptic_core"],doc["inputs"]["core"] if row["actor"]=="coaptic" else None)
                self.assertTrue(t["result"]["recovered"])
                self.assertEqual(t["result"]["counts_match"] and t["result"]["same_ack"],
                                 t["status"]=="PASS")
        self.assertEqual(sorted(seen),list(range(20)))
        for name in ("omit","same","count","fresh","reported","duplicate","cohort"):
            bad = deepcopy(doc)
            item = bad["rows"][4]
            if name == "omit":
                bad["rows"].pop()
            elif name == "same":
                item["verdict"]["counts_match"] = True
            elif name == "count":
                item["trial"]["events"][-1]["reply"] = None
            elif name == "fresh":
                item["verdict"]["recovered"] = False
            elif name == "reported":
                item["verdict"]["status"] = "PASS"
            elif name == "duplicate":
                bad["rows"][2] = deepcopy(bad["rows"][0])
            else:
                item["trial"]["binding"]["birth_us"] += 1_000_000
            with self.subTest(name=name), self.assertRaises(ValueError):
                retry.verify(bad,suite)

    def test_discovery_roles(self):
        raw = get("discovery-roles-1")
        base = progress.load_release()
        suite = progress.PINS["discovery-roles-1"][1]
        verify = progress.discovery_roles.verify
        verify(raw, suite, base)
        for name in ("guard", "roster", "process", "restart", "quiet", "diagnostics"):
            doc = deepcopy(raw)
            row = doc["rows"][0]
            if name == "guard":
                pair = doc["cli_checks"]["after"]
                pair[1] = pair[0] + 49_999_999
            elif name == "roster":
                doc["rows"].pop()
            elif name == "process":
                row["server"] = doc["rows"][1]["server"]
            elif name == "restart":
                row["final_server"] = doc["rows"][1]["final_server"]
            elif name == "quiet":
                row["quiet"][1] = row["quiet"][0] + 49_999_999
            else:
                row["stderr_empty"] = False
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify(doc, suite, base)

        record = json.loads((progress.ROOT/"progress.json").read_bytes())
        rows = [r for r in record["rows"] if "DISCOVERY" in r["case"] and not r["scheduled"]]
        manifest = record["files"]["discovery-roles-1.json"]
        self.assertIsNone(manifest["core"])
        self.assertEqual(manifest["server_core"], raw["original"]["core"])
        self.assertEqual(manifest["client_core"], raw["client_build"]["core"])
        self.assertEqual(manifest["client_suite"], raw["client_build"]["suite"])
        self.assertEqual(manifest["original_suite"], raw["original"]["original"])
        self.assertEqual(len(rows), 45)
        queries = get("discovery-queries-1")
        manifest = record["files"]["discovery-queries-1.json"]
        self.assertIsNone(manifest["core"])
        self.assertEqual(manifest["query_clients"], ["coap-rs", "go-coap", "libcoap"])
        self.assertEqual(manifest["query_suite"], queries["query_build"]["suite"])
        seen = {"discovery-roles-1.json": [], "discovery-queries-1.json": []}
        for r in rows:
            for t in r["trials"]:
                file, pointer = t["evidence"].split("#/rows/")
                seen[file].append(int(pointer))
                receipt = raw if file == "discovery-roles-1.json" else queries
                actual = receipt["rows"][int(pointer)]
                client, server, query = actual["spec"]
                self.assertEqual(t["suite"], receipt["suite"])
                self.assertIn(query, t["profile"])
                self.assertEqual(t["body_bytes"], actual["verdict"]["bytes"])
                self.assertEqual(t["mode"], actual["verdict"]["mode"])
                self.assertEqual(t["mode"] == "filtered", (bool(query) or client == "reference")
                                 and server in ("aiocoap", "libcoap"))
                self.assertEqual((r["actor"], r["server"]),
                                 (server, "") if client == "reference" else (client, server))
                self.assertEqual(t["coaptic_core"], raw["client_build"]["core"] if client == "coaptic"
                                 else raw["original"]["core"] if server == "coaptic" else None)
        self.assertEqual(sorted(seen["discovery-roles-1.json"]), list(range(37)))
        self.assertEqual(sorted(seen["discovery-queries-1.json"]), list(range(65)))

    def test_discovery_query_binding(self):
        queries = get("discovery-queries-1")
        base = progress.load_release()
        suite = progress.PINS["discovery-queries-1"][1]
        verify = progress.discovery_roles.verify_queries
        verify(queries, suite, base)
        for name in ("image", "adapter", "log", "receipt", "repeat", "protocol", "role", "pilot"):
            doc = deepcopy(queries)
            row = next(r for r in doc["rows"] if r["spec"][0] == "coap-rs")
            if name == "image":
                row["client"]["image"] = doc["original"]["binaries"]["coap-rs"]
                row["client"]["binding"] = progress.discovery_roles.binding("client", row["client"])
            elif name == "adapter":
                doc["query_build"]["images"]["coap-rs"] = row["server"]["image"]
            elif name == "log":
                del doc["query_build"]["logs"]["go.log"]
            elif name == "receipt":
                row["result"] = "RESULT 69 00"
            elif name == "repeat":
                doc["rows"] = [r for r in doc["rows"] if r["spec"][0] != "coaptic"]
            elif name == "protocol":
                row["verdict"]["mode"] = "filtered"
            elif name == "role":
                row["spec"][0] = "aiocoap"
            else:
                doc["diagnostic"] = True
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify(doc, suite, base)

    def test_independent_campaign(self):
        receipt = get("edhoc-current")
        edhoc_current.verify(receipt)
        for change in ("core", "donor", "stale", "role", "recovery", "source"):
            doc = deepcopy(receipt)
            run = doc["campaigns"]["options"]
            if change == "core":
                run["sources"]["core"]["commit"] = "a"*40
            if change == "donor":
                run["binaries"]["coaptic"] = doc["campaigns"]["profiles"]["binaries"]["coaptic"]
            if change == "stale":
                doc["units"]["coaptic"]["fresh"] = True
            if change == "role":
                run["rows"][0]["inputs"]["coaptic_role"] = "initiator"
            if change == "recovery":
                run["binaries"]["recovery"] = run["binaries"]["coaptic"]
            if change == "source":
                run["sources"]["companion"]["commit"] = "b"*40
            del run["checksum"]
            run["checksum"] = edhoc_evidence.checksum(run)
            with self.subTest(change=change), self.assertRaises(ValueError):
                edhoc_current.verify(doc)

    def test_edhoc_substitution_before_export(self):
        receipt = get("edhoc-current")
        for field, value in (("rustc", "different"), ("target", "other"), ("extra", "private")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                edhoc_current.verify(dict(receipt, **{field:value}))
        for kind, edit in (
                ("udp", lambda run: run.update(platform="private")),
                ("profiles", lambda run: run["native"]["configuration"].update(CONFIG_X="private")),
                ("profiles", lambda run: run["rows"][0].update(messages=["?"]*4)),
                ("wire", lambda run: run["rows"][0].update(raw_sha256="")),
                ("options", lambda run: run.update(method=0)),
                ("recovery", lambda run: run["rows"][0]["counts"].update(handled=-1)),
                ("udp", lambda run: run["rows"][0]["packets"][0].update(hex="00")),
                *((k, lambda run: run["rows"][0]["packets"].__delitem__(slice(1,None)))
                  for k in ("wire", "options", "udp"))):
            doc = deepcopy(receipt)
            run = doc["campaigns"][kind]
            edit(run)
            del run["checksum"]
            run["checksum"] = edhoc_evidence.checksum(run)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                edhoc_current.verify(doc)

    def test_sealed(self):
        for key in progress.PINS:
            data = get(key)
            data["suite"] = "1"*40
            with self.subTest(key=key), self.assertRaises(ValueError):
                progress.pinned(key, json.dumps(data).encode())

    def test_donor(self):
        for key in ("tokens","interruption"):
            doc = get("retained-gap-1")
            peers = doc[key] if key=="tokens" else doc[key]["rows"]
            peers["libcoap"] = deepcopy(peers["coaptic"])
            with self.assertRaises(ValueError):
                progress.distinct(doc)

    def test_tag(self):
        for i, key, value in ((0,"rx","61455100b0d10ef2ff30"),
                              (18,"rx","6244001fca11d10eeaff73746f726564"),
                              (16,"ack","6000001e")):
            events = get("upload-1")["isolation"]["coaptic"]["stable"]["events"]
            events[i][key] = value
            with self.assertRaises((ValueError, wire.Mismatch)):
                progress.tag_control(events)
        events = get("upload-1")["isolation"]["libcoap"]["rotating"]["events"]
        events[16]["ns"] = 100_000
        with self.assertRaises(ValueError):
            progress.tag_control(events)

    def test_serial(self):
        row = get("upload-1")["uploads"][1]
        row["elapsed_ns"] = 1
        with self.assertRaises(ValueError):
            uploads.grade(row)
        row = get("upload-1")["uploads"][1]
        row["checks"][0]["at"] = False
        with self.assertRaises(ValueError):
            uploads.grade(row)

    def test_format(self):
        row = get("upload-1")["uploads"][1]
        block = row["blocks"][0]
        self.assertIn("112ad102",block["tx"])
        block["tx"] = block["tx"].replace("112ad102","112bd102",1)
        self.assertEqual(uploads.grade(row)["status"],"FAIL")

    def test_wide(self):
        row = next(r for r in get("wide-1")["rows"] if r["status"]=="PARTIAL")
        row["events"][-1]["wrong"] = row["events"][-1]["rx"]
        with self.assertRaises(ValueError):
            progress.partial_control(row)

    def test_discovery(self):
        row = get("vectors-1")["gets"][-1]
        a,b = row["events"]
        for key in ("tx","rx"):
            b[key] = b[key][:4]+a[key][4:8]+b[key][8:]
        with self.assertRaises(ValueError):
            progress.check_get_ids(row)

    def test_authenticated_controls(self):
        from replay_effects import grade
        rows=get("effects-2")["rows"]
        for mutation in ("silent", "clock", "mid", "alias", "payload"):
            direction="libcoap->aiocoap" if mutation=="payload" else "libcoap->coaptic"
            row=deepcopy(rows[direction])
            steps=row["steps"]
            repeat=steps["replay"]
            fresh=steps["fresh"]
            if mutation=="silent":
                repeat["trace"][0]["time_ns"]=repeat["result"]["end_ns"]-1
            if mutation=="clock":
                fresh["result"].update(elapsed_ns=1,elapsed_us=.001,host_total_ns=2,host_total_us=.002)
            if mutation=="mid":
                mid=repeat["trace"][0]["hex"][4:8]
                for event in fresh["trace"]:
                    raw=event["hex"]
                    event["hex"]=event["forwarded_hex"]=raw[:4]+mid+raw[8:]
            if mutation=="alias":
                other=steps["baseline"]["trace"][0]["relay"]
                fresh["trace"][0]["source"]=fresh["trace"][1]["destination"]=other
            if mutation=="payload":
                ack=repeat["trace"][1]
                ack["hex"]=ack["forwarded_hex"]=ack["hex"].split("ff",1)[0]+"ff"
                repeat["result"]["received"]=[ack["hex"]]
            with self.subTest(mutation=mutation),self.assertRaises((ValueError,AssertionError)):
                grade(direction,row)

    def test_capacity_receipts(self):
        from state_controls import removals
        from tagged_client import verify
        record=get("capacity-1")
        row=record["rows"]["coaptic"]
        outcome=record["details"]["coaptic"]
        self.assertEqual(removals(row,outcome),(4,2))
        step=row["steps"][7]
        step["events"][0]["time"]=step["end"]-1
        with self.assertRaises(ValueError):
            removals(row,outcome)
        for field in ("finished","python","system"):
            doc=get("tagged-1")
            del doc[field]
            with self.assertRaises(ValueError):
                verify(doc,doc["suite"])
        doc=get("tagged-1")
        doc["suite"]="invalid"
        with self.assertRaises(ValueError):
            verify(doc,doc["suite"])

    def test_tagged_capacity(self):
        from tagged_client import replay
        for mutation in ("refusal","reuse","quiet","block","receipt","ack","extra"):
            row=get("tagged-1")["row"]
            events=row["trace"]
            if mutation=="refusal":
                events[1]["value"]=events[1]["value"].replace("0 1 1","1 1 1")
            elif mutation=="reuse":
                events[-3]["value"]="RELEASE 1 1 0 0 0"
            elif mutation=="quiet":
                events[2]["end"]=events[2]["start"]+1
            elif mutation=="block":
                events[0]["value"]=events[0]["value"][:-2]+"ff"
            elif mutation=="receipt":
                e=next(e for e in events if str(e["value"]).startswith("RESULT"))
                e["value"]+="00"
            elif mutation=="ack":
                events[3]["value"]="60000000"
            else:
                events.append(events[-1])
            with self.subTest(mutation=mutation),self.assertRaises((ValueError,wire.Mismatch)):
                replay(row)

    def test_rs_stale_delivery(self):
        import watch_rs
        data = get("rs-watch-1")
        verify = lambda doc: watch_rs.verify(doc, progress.PINS["rs-watch-1"][1])
        result = verify(data)
        self.assertEqual(result["clean"]["delivered"], ["0","1","2"])
        self.assertEqual(result["stale"]["delivered"], ["0","1","9"])
        for alter in (
                lambda d: d.update(system=3),
                lambda d: d.update(suite="f"*40),
                lambda d: d["rows"]["stale"]["verdict"].update(status="PASS"),
                lambda d: d["rows"]["clean"]["trace"][0].update(value=" 42010000"),
                lambda d: d["rows"]["clean"]["trace"][0].update(peer=float(d["rows"]["clean"]["peer"])),
                lambda d: d["rows"].update(stale=d["rows"]["clean"])):
            doc=deepcopy(data)
            alter(doc)
            with self.assertRaises(ValueError):
                verify(doc)

    def test_go_profiles(self):
        import observe_go
        doc=get("go-observe-1")
        check=observe_go.verify(doc,doc["suite"])
        self.assertEqual(check["default"]["server"]["late"], ["5"])
        self.assertTrue(check["single"]["server"]["reset"])
        for row in check.values():
            self.assertEqual(row["capacity"]["status"], "PASS")
            self.assertEqual(row["capacity"]["waves"][1]["no_op"], ["f"])
        for change in ("remove", "swap", "receipt", "reset", "short", "admission", "identity"):
            data=deepcopy(doc)
            first,second=data["rows"]["default"],data["rows"]["single"]
            events=first["server"]["trace"]
            if change=="remove":
                events[-3]["wire"]=""
            if change=="swap":
                data["rows"]["default"],data["rows"]["single"]=second,first
            if change=="receipt":
                first["server"]["verdict"].update(status="PASS")
            if change=="reset":
                next(e for e in events if e["wire"].startswith("7000"))["wire"]="7000"
            if change=="short":
                second["server"]["trace"][-3]["elapsed"]=1
            if change=="admission":
                first["capacity"]["verdict"]["waves"][1]["cancelled"].append("f")
            if change=="identity":
                first["binary"]=second["binary"]
            with self.subTest(change=change),self.assertRaises(ValueError):
                observe_go.verify(data,doc["suite"])

    def test_go_profile_mutations(self):
        import observe_go
        doc=get("go-observe-1")
        row=doc["rows"]["default"]
        server=deepcopy(row["server"])
        for event in server["trace"][1:]:
            event["start"]+=3_000_000_000
        with self.assertRaises(ValueError):
            observe_go.lifecycle(server)
        for attack in ("serial","non"):
            sample=deepcopy(row["capacity"])
            note=sample["steps"][3]["events"][1]
            if attack=="serial":
                note["wire"]=note["wire"][:-6]+"08ff31"
            else:
                note["wire"]="51"+note["wire"][2:]
                del note["ack"]
            with self.assertRaises(ValueError):
                observe_go.capacity_result(sample)
        with self.assertRaises(ValueError):
            observe_go.verify(dict(doc,system="changed"), doc["suite"])

    def test_release_coverage(self):
        import scope_gate
        doc=json.loads((progress.ROOT/"progress.json").read_bytes())
        gate=scope_gate.evaluate(doc)
        self.assertEqual(gate,doc["gate"])
        self.assertEqual(gate["status"],"PARTIAL")
        self.assertEqual(gate["unreached_faults"],[])
        self.assertEqual(gate["screening"]["at_floor"],{"driver":0,"server":0})
        for edit in (
                lambda d: d["open"].pop(),
                lambda d: d["open"].append(d["open"][0]),
                lambda d: d["versions"].update(coaptic="other"),
                lambda d: d["rows"][0].update(case="OTHER"),
                lambda d: d["rows"][0].update(status="FAIL"),
                lambda d: d["rows"][0].update(trials=[]),
                lambda d: d["rows"][0].update(scheduled=1),
                lambda d: d["rows"][0]["trials"][0].update(evidence=""),
                lambda d: d["rows"].pop(),
                lambda d: next(r for r in d["rows"] if r["role"]=="pair" and
                               r["actor"]=="coaptic").update(server="coaptic"),
                lambda d: d["servers"].update(minimum_ticks=0),
                lambda d: d["servers"]["rows"][0]["windows"].pop(),
                lambda d: d["rows"][0].update(status="NOT APPLICABLE")):
            bad=deepcopy(doc)
            edit(bad)
            with self.assertRaises(ValueError):
                scope_gate.evaluate(bad)

    def test_evidence_substitution(self):
        import scope_gate
        doc=json.loads((progress.ROOT/"progress.json").read_bytes())
        def swap(rows):
            a,b=[r for r in rows if r["case"]=="R-CAPACITY" and
                 r["role"]=="client" and r["actor"] in ("coaptic","coap-rs")]
            for k in ("status","trials"):
                a[k],b[k]=b[k],a[k]
        def lost(rows,case):
            return next(t for r in rows if r["case"]==case
                        for t in r["trials"] if t["status"]=="PASS")
        def retry(rows):
            return next(t for r in rows for t in r["trials"] if t["evidence"].startswith("go-loss-1.json#"))
        for edit in (
                lambda d: d.pop("files"),
                lambda d: d.update(archive_core="0"*40),
                lambda d: d["files"]["go-loss-1.json"].update(suite="0"*40),
                lambda d: d["open"][0].update(reason="all tests succeeded"),
                lambda d: swap(d["rows"]),
                lambda d: retry(d["rows"])["metrics"].update(drop=0),
                lambda d: d["servers"]["rows"][0]["windows"][0].update(n=10000000,misses=-99),
                lambda d: d["servers"]["rows"][0]["windows"][0].update(n=201),
                lambda d: d["servers"]["rows"][0].update(actor="go-coap")):
            bad=deepcopy(doc)
            edit(bad)
            with self.assertRaises(ValueError):
                scope_gate.evaluate(bad)
        for case in scope_gate.LOSS:
            bad=deepcopy(doc)
            lost(bad["rows"],case)["loss_injected"]="no"
            with self.assertRaisesRegex(ValueError,"scheduled drop"):
                scope_gate.evaluate(bad)

    def test_tag_overlap(self):
        import tag_overlap as tag
        doc=get("tag-pairs-1")
        result=tag.verify(doc,doc["suite"])
        self.assertEqual(result["default"]["status"],"PARTIAL")
        self.assertEqual(result["pair"]["status"],"FAIL")
        self.assertEqual(result["pair"]["requests"],17)
        for actor in ("libcoap","coap-rs","aiocoap"):
            self.assertEqual(result[actor]["status"],"PASS")
            self.assertEqual(result[actor]["requests"],64)
            self.assertEqual(len(result[actor]["receipts"]),4)
        for attack in ("time","mid","code","port","body","duplicate","reused","extra","result"):
            row=deepcopy(doc["rows"][{"time":"default","mid":"pair","code":"pair"}.get(attack,"aiocoap")])
            trace=row["trace"]
            if attack=="time":
                trace[-1]["end"]=trace[-1]["start"]+1
            if attack=="mid":
                trace[-1]["value"]=trace[-1]["value"][:4]+"ffff"+trace[-1]["value"][8:]
            if attack=="code":
                trace[-1]["value"]="6801"+trace[-1]["value"][4:]
            if attack=="port":
                trace[4]["peer"]+=1
            if attack=="body":
                trace[4]["value"]=trace[4]["value"][:-2]+"00"
            if attack=="duplicate":
                trace[4]["value"]=trace[1]["value"]
            if attack=="reused":
                trace[4]["value"]=trace[4]["value"][:4]+trace[1]["value"][4:8]+trace[4]["value"][8:]
            if attack=="extra":
                trace.append(trace[-1])
            if attack=="result":
                trace[-2]["value"]="RESULT 1 A 68 0000"
            with self.subTest(attack=attack), self.assertRaises((ValueError,wire.Mismatch)):
                tag.replay(row)

    def test_fresh_overlap_substitution(self):
        import tag_overlap as tag
        doc=get("tag-pairs-1")
        doc.update(suite="a"*40,sources=tag.sources())
        tag.verify(doc,doc["suite"])
        for donor,target in (("coap-rs","pair"),("libcoap","default"),("pair","default")):
            rows=deepcopy(doc["rows"])
            for field in ("trace","peer","port","verdict"):
                rows[target][field]=rows[donor][field]
            with self.subTest(donor=donor),self.assertRaises(ValueError):
                tag.verify(dict(doc,rows=rows),doc["suite"])

    def test_tag_diagnostic_boundaries(self):
        from tag_overlap import replay
        doc=get("tag-pairs-1")
        row=doc["rows"]["pair"]
        # Request MIDs and IDs echoed in responses use different namespaces.
        for pos in (4,5):
            item=row["trace"][pos]
            item["value"]=item["value"][:4]+"7a00"+item["value"][8:]
        self.assertEqual(replay(row),row["verdict"])
        late=doc["rows"]["default"]
        for i,e in enumerate(late["trace"]):
            e.update(start=i*2_000_000_000,end=(i+1)*2_000_000_000)
        late["trace"][-1]["end"]+=200_000_000
        with self.assertRaisesRegex(ValueError,"round budget"):
            replay(late)

    def test_fresh_c_requires_the_separate_build_pin(self):
        original = get("libcoap-source-1")
        progress.verify_fresh_c(original)
        for field in original["receipt"]["files"]:
            altered = get("libcoap-source-1")
            altered["receipt"]["files"][field] = "c"*64
            if field==progress.source_limit.boot.ARCHIVE:
                altered["policy"]["archive"]="c"*64
            with self.assertRaisesRegex(ValueError,"substituted native"):
                progress.verify_fresh_c(altered)

    def test_rejected_security_exchanges_remain_visible(self):
        mod = progress.provider_results
        doc = get("handshake-1")
        doc["cases"][2].update(issue="accepted-corruption",status="FAIL",
                                work=dict(receiver="aquilliam",stage="message_3",size=19,sha256="a"*64))
        doc["cases"][5].update(issue="application-mismatch",status="FAIL",
                                work=dict(receiver="coaptic",stage="application",fields=["payload"]))
        doc["cases"][0].update(issue="startup",status="BLOCKED",events=[],work=None)
        doc["cases"][1]["work"]["exporters"][0]["equal"] = False
        doc["cases"][1]["status"] = "FAIL"
        mod.hand.verify(doc, progress.PINS["handshake-1"][1])
        rows = list(mod.hand_rows(doc))
        rendered = "\n".join(mod.markdown(dict(limits=mod.LIMITS,rows=rows)))
        self.assertIn("4 equal exports",rendered)
        self.assertIn("accepted-corruption",rendered)
        self.assertIn("coaptic at application, payload",rendered)
        self.assertEqual(rendered.count("| FAIL |"),3)
        self.assertEqual(rendered.count("| BLOCKED |"),1)

    def test_live_catalog_is_additive_and_reports_are_not_corrections(self):
        import errata_review as e
        base = e.load(progress.ROOT)
        latest = e.current()
        self.assertEqual(latest["items"][:-2], base["items"])
        self.assertEqual(latest["counts"], dict(base["counts"], Reported=15))
        self.assertEqual([(x["doc-id"], x["section"], x["errata_status_code"])
                          for x in latest["items"][-2:]],
                         [("RFC8949", k, "Reported") for k in ("2", "3.4.3")])
        self.assertNotIn("9408", e.REVIEW)
        self.assertNotIn("9409", e.REVIEW)

    def test_errata_preimage_and_status_drift(self):
        import errata_review as index
        import tempfile
        record=index.load(progress.ROOT)
        self.assertEqual(len(record["scope"]),25)
        self.assertEqual(record["counts"]["Verified"],8)
        with tempfile.TemporaryDirectory() as tmp:
            root=index.Path(tmp)
            (root/index.FILE).write_bytes((progress.ROOT/index.FILE).read_bytes()+b" ")
            with self.assertRaises(ValueError):
                index.load(root)
        row={k:record["items"][0][k] for k in index.KEYS}
        row.update(orig_text="old",correct_text="corrected",notes="fixture")
        sample={"items":index.project([row]), "scope":index.scope()}
        index.check([row,dict(row,**{"doc-id":"RFC1234"})],sample)
        for rows in ([row,row],[dict(row,errata_status_code="Verified")],
                     [dict(row,errata_id="10001")],[dict(row,notes="amended")],
                     [dict(row,section="4")],[dict(row,**{"doc-id":"RFC1234"})]):
            with self.assertRaises(ValueError):
                index.check(rows,sample)

    def test_provider_campaigns(self):
        keys = ("handshake-1","provider-oscore-1","cgo-stdio-1","cgo-udp-1","reverse-abort-1","rs-edhoc-1","ack-recheck-1","py-agreement-1","py-agreement-c-1")
        docs = {key:get(key) for key in keys}
        progress.provider_results.verify(docs,progress.PINS)
        rows = progress.provider_results.summary(docs)["rows"]
        self.assertEqual(len(rows),48)
        self.assertEqual(len({r["id"] for r in rows}),48)
        self.assertEqual(len({r["evidence"] for r in rows}),48)
        pairs=[r for r in rows if r["id"].startswith("C-GO/")]
        self.assertEqual(len(pairs),8)
        self.assertTrue(all(r["core"] is None for r in pairs))
        self.assertEqual(len({r["direction"] for r in pairs if r["transport"]=="udp"}),2)
        self.assertEqual(sum(r["case"]=="S-OSCORE-INTEROP" for r in rows),6)
        self.assertEqual(sum(r["core"] is not None for r in rows),26)
        agreement=[r for r in rows if r["id"].startswith("Agreement/")]
        self.assertEqual(len(agreement),4)
        for row in agreement:
            self.assertEqual(row["core"] is not None,"coaptic" in row["direction"])
            self.assertIn("Pure Python cbor2",row["profile"])
            self.assertEqual(row["status"],"PASS")
        self.assertEqual(sum(r["id"].startswith("Rust-C/") for r in rows),6)
        self.assertTrue(docs["ack-recheck-1"]["grade"]["repair_demonstrated"])
        self.assertEqual({r["id"] for r in rows if r["status"]=="FAIL"},
                         {"ACK/before/matched-1","ACK/before/matched-2"})
        reverse=[r for r in rows if r["id"].startswith("Reverse/")]
        self.assertEqual(len(reverse),5)
        self.assertTrue(all(r["error_delivery"]=="NOT TESTED" for r in reverse))
        self.assertEqual(sum("Authentication" in r["actual"] for r in reverse),3)
        altered=deepcopy(docs)
        record=altered["reverse-abort-1"]["rows"][0]["events"][0]
        empty=progress.provider_results.hand.digest(b"")
        record.update(input_sha256=empty,output_sha256=empty)
        with self.assertRaises(ValueError):
            progress.provider_results.verify(altered,progress.PINS)
        self.assertEqual(sum("ERROR " in r["actual"] for r in rows if r not in pairs),5)
        for r in rows:
            key,pointer = r["evidence"].split(".json#/")
            raw = docs[key]
            self.assertEqual(r["suite"],progress.PINS[key][1])
            if key=="ack-recheck-1":
                i=int(pointer.split("/")[-1])
                self.assertEqual(r["core"],raw["images"][raw["rows"][i]["arm"]]["core"])
                self.assertEqual(r["status"],raw["grade"]["results"][i])
                continue
            if r["core"]:
                self.assertEqual(r["core"],progress.record_core(raw))
            for token in pointer.split("/"):
                raw = raw[int(token)] if isinstance(raw,list) else raw[token]
            self.assertTrue(raw)
            if r in pairs or r in reverse:
                self.assertEqual(r["status"],raw["status"])
            else:
                self.assertEqual(r["status"],"PASS")
        import test_provider_oscore
        self.assertEqual(test_provider_oscore.attack(docs[keys[1]]),66)
        for key in keys:
            altered = deepcopy(docs)
            altered[key]["diagnostic"] = True
            with self.assertRaises(ValueError):
                progress.provider_results.verify(altered,progress.PINS)

    def test_population(self):
        docs = {k:get(k) for k in progress.PINS}
        base = progress.load_release()
        data = progress.build(base,docs)
        index = {(r["case"],r["role"],r["actor"],r["server"]):r for r in data["rows"]}
        self.assertEqual(len(index),len(data["rows"]))
        self.assertEqual(sum(r["scheduled"] for r in index.values()),370)
        observed = data["directed_blocks"]
        self.assertEqual(len(observed),9)
        self.assertEqual([(r["status"],r["ordinary"],r["transfer"]) for r in observed
                          if r["case"]=="Q1-SERVER-64"],[("NOT IMPLEMENTED","PASS","NOT TESTED")])
        self.assertEqual({r["actor"]:(r["status"],r["transfer"]) for r in observed
                          if r["case"]=="Q2-REQUEST-SERVER"}, {
            "coaptic":("PASS","PASS"),"libcoap":("PARTIAL","NOT TESTED"),
            "go-coap":("PASS","NOT IMPLEMENTED"),"coap-rs":("FAIL","FAIL"),
            "aiocoap":("FAIL","FAIL")})
        for r in observed:
            entry = index[r["case"],"server",r["actor"],""]
            self.assertFalse(entry["scheduled"])
            self.assertEqual(entry["status"],r["status"])
            self.assertEqual(entry["trials"][0]["coaptic_core"],
                             "da69b4973f02807067f0b7eb7ea4aca2ad68c89e" if r["actor"]=="coaptic" else None)
        for key, verdict in (
            (("R-CAPACITY","client","go-coap",""),"PASS"),
            (("R-CAPACITY","client","aiocoap",""),"PASS"),
            (("R-CAPACITY","client","libcoap",""),"PASS"),
            (("R-CAPACITY","client","coap-rs",""),"FAIL"),
            (("P-EXT-TOKEN","client","go-coap",""),"NOT IMPLEMENTED"),
            (("P-EXT-TOKEN","client","coap-rs",""),"FAIL"),
            (("P-EXT-TOKEN","client","aiocoap",""),"NOT IMPLEMENTED"),
            (("P-EXT-TOKEN-ADAPTED","client","aiocoap",""),"FAIL"),
            (("R-SOAK","client","go-coap",""),"FAIL"),
            (("S-EDHOC","pair","aiocoap","coaptic"),"PARTIAL"),
            (("S-EDHOC","pair","coaptic","aiocoap"),"PARTIAL"),
            (("S-EDHOC-COAP","pair","aiocoap","coaptic"),"FAIL"),
            (("S-EDHOC-COAP","pair","coaptic","aiocoap"),"FAIL"),
            (("P-REQUEST-TAG","client","go-coap",""),"FAIL"),
            (("P-REQUEST-TAG","client","aiocoap",""),"PASS"),
            (("P-OBSERVE","client","libcoap",""),"FAIL"),
            (("P-OBSERVE","server","go-coap",""),"FAIL"),
            (("R-CAPACITY","server","go-coap",""),"PASS"),
            (("P-OBSERVE","client","coap-rs",""),"FAIL"),
            (("P-OBSERVE-RESET","client","coap-rs",""),"FAIL"),
            (("P-OBSERVE-RESET","client","coaptic",""),"PASS"),
            (("S-OSCORE-REPLAY","pair","libcoap","coaptic"),"PASS"),
            (("P-EXT-TOKEN","server","coaptic",""),"PARTIAL"),
            (("P-OBSERVE","client","go-coap",""),"PASS"),
            (("P-OBSERVE-RESET","client","go-coap",""),"FAIL"),
            (("I-BLOCK1","pair","coap-rs","libcoap"),"FAIL"),
            (("I-BLOCK1","pair","coaptic","libcoap"),"PASS"),
        ):
            self.assertEqual(index[key]["status"],verdict)
        for actor in ("go-coap","coap-rs","aiocoap"):
            for case,role in (("Q1-INCOMPLETE-EFFECT","server"),("Q2-UNSOLICITED-PREFIX","client")):
                control = index[case,role,actor,""]
                self.assertFalse(control["scheduled"])
                self.assertEqual(control["status"], "PASS" if actor=="go-coap" and role=="server" else "FAIL")
                self.assertEqual(index["P-QBLOCK",role,actor,""]["status"], "NOT TESTED")
        for case,expected in (("P-EXT-TOKEN",["NOT IMPLEMENTED"]*4),
                              ("P-TOKEN-CONTROL",["PASS"]*2),
                              ("P-EXT-TOKEN-ADAPTED",["PASS"]*3+["FAIL"]*2+["PASS"])):
            client = index[case,"client","aiocoap",""]
            trials = [t for t in client["trials"] if t["evidence"].startswith("python-token-1.")]
            self.assertEqual([t["status"] for t in trials],expected)
            self.assertEqual(client["scheduled"],case=="P-EXT-TOKEN")
        capacity=index["R-CAPACITY","client","coaptic",""]
        self.assertEqual(capacity["trials"][-1]["metrics"]["recovered"],3)
        self.assertEqual(capacity["trials"][-1]["coaptic_core"],docs["coaptic-limit-1"]["compiled"])
        self.assertEqual([t["status"] for t in index["R-CAPACITY","client","coap-rs",""]["trials"][-2:]],
                         ["PASS","FAIL"])
        seen=set()
        for key, row in index.items():
            for trial in row["trials"]:
                path = trial["evidence"]
                self.assertNotIn(path,seen)
                seen.add(path)
                file,pointer = path.split("#/")
                obj = base if file=="../results.json" else docs[file[:-5]]
                for part in pointer.split("/"):
                    part = part.replace("~1","/").replace("~0","~")
                    obj=obj[int(part)] if isinstance(obj,list) else obj[part]
                self.assertIsNotNone(obj)
        for case in ("P-EXT-TOKEN","P-BLOCK1-FINAL-ECHO"):
            rows=index[case,"client","coaptic",""]["trials"]
            self.assertEqual(rows[-1]["coaptic_core"],docs["wide-1"]["core"])


class Timing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = progress.ROOT/"paced"
        cls.row=json.loads(gzip.decompress((path/"00.json.gz").read_bytes()))
        cls.partial=json.loads(gzip.decompress((path/"31.json.gz").read_bytes()))

    def test_percentiles(self):
        self.assertEqual(pace.quantiles_us(range(1000,101_000,1000)),[50,99])
        metrics=pace.grade(self.row,128,archived=True)
        self.assertEqual(metrics["useful"],1024)
        self.assertEqual(metrics["missed"],4)

    def test_gate(self):
        for field,value in (("error","timeout"),("elapsed_ns",7200*10**9),
                            ("elapsed_ns",self.row["elapsed_ns"]+.5)):
            with self.assertRaises(ValueError):
                pace.grade(dict(self.row,**{field:value}),128,archived=True)

    def test_cpu(self):
        for k,amount in ((0,60),(1,2**63)):
            after=deepcopy(self.row["after"])
            after["server"][k]+=amount
            with self.assertRaises(ValueError):
                pace.grade(dict(self.row,after=after),128,archived=True)

    def test_timeout(self):
        self.assertEqual(pace.incomplete(self.partial)["useful"],26)
        groups=self.partial["groups"][:-1]
        with self.assertRaises(ValueError):
            pace.incomplete(dict(self.partial,groups=groups))

    def test_identifiers(self):
        row=self.row["warm"][0][0]
        lane,start,end,response=row
        mid=int(response[4:8],16)
        good=response[:8]+f"{mid^0xa5a5:04x}"+response[12:]
        self.assertEqual(pace.checked_trace([[lane,start,end,good]],0),[row])
        bad=good[:4]+good[8:12]+good[4:8]+good[12:]
        for reply in (response,bad):
            with self.assertRaises(ValueError):
                pace.checked_trace([[lane,start,end,reply]],0)


if __name__=="__main__":
    unittest.main()
