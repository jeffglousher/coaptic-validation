"""Verify isolated CoRE Link Format decoder replay, tamper rejection and reporting."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

import current_ledger as ledger
import current_report as report
import fresh_sources as src
import link_codec as codec
import link_codec_view as view
import link_probe as probe
import link_vectors as spec


def encode_transcript(peer,ticket,case,modules,*,reject=False,links=None):
    lines=[]
    if peer=="aiocoap":
        for k,v in modules.items():
            lines.append(f"M\t{k}\t{v}")
    lines.append(f"R\t{ticket}\t{case['body'].encode().hex()}")
    if reject:
        lines.append("REJECT")
    else:
        for target,attrs in (case["links"] if links is None else links):
            lines.append(f"T\t{target.encode().hex()}")
            for k,v in attrs:
                if v is None:
                    lines.append(f"F\t{k.encode().hex()}")
                else:
                    lines.append(f"V\t{k.encode().hex()}\t{v.encode().hex()}")
        lines.append("END")
    sep="\r\n" if peer=="aiocoap" else "\n"
    return (sep.join(lines)+sep).encode("ascii")


def make_run(root):
    plan=spec.plan()
    py_mods={k:sha256((k+"-wheel").encode()).hexdigest() for k in probe.PY}
    inputs=dict(
        aiocoap=src.AIOCOAP,
        coaptic=src.CANDIDATE,
        compiler=f"rustc 1.99.1 ({probe.COMPILER})\nhost: {src.TARGET}",
        crate=probe.CRATE,
        crate_sha256=probe.LOCK,
        drivers={k:sha256(k.encode()).hexdigest() for k in probe.FILES},
        editions=dict(probe.EDITIONS),
        modules=dict(probe.RUST),
        package=src.AIOSHA,
        python="3.14.4 synthetic",
        python_modules=py_mods,
        python_sha256="a"*64,
        suite="b"*40,
        wheel="c"*64,
    )
    rust={
        name:dict(
            adapter="d"*64,
            command=["rustc","--edition="+probe.EDITIONS[name],"main.rs","-o","decode.exe"],
            exit=0,
            image=("1" if name=="coaptic" else "2")*64,
            log="e"*64,
            module=probe.RUST[name],
        )
        for name in probe.RUST
    }
    tickets=[f"{i:032x}" for i in range(len(plan["jobs"]))]
    src.save(root/"schedule.json",dict(plan=plan,inputs=inputs,tickets=tickets))
    src.save(root/"frozen.json",dict(plan=plan,inputs=inputs,tickets=tickets,rust=rust))
    rows=[]
    for job,ticket in zip(plan["jobs"],tickets,strict=True):
        peer=job["peer"]
        case=plan["cases"][job["vector"]]
        reject=peer=="aiocoap" and case["case"]=="extension-equals"
        override=[["/a",[["title","a\\\\b"]]]] if peer=="aiocoap" and case["case"]=="quoted-backslash" else None
        raw=encode_transcript(peer,ticket,case,py_mods,reject=reject,links=override)
        code=2 if reject else 0
        image=inputs["wheel"] if peer=="aiocoap" else rust[peer]["image"]
        row=dict(
            job,
            ticket=ticket,
            started=f"2026-12-18T13:17:{job['index']//2:02d}.000000+00:00",
            ended=f"2026-12-18T13:17:{job['index']//2:02d}.100000+00:00",
            exit=code,
            stdout=raw.hex(),
            truncated=False,
            stdout_sha256=sha256(raw).hexdigest(),
            stderr_sha256=sha256(b"").hexdigest(),
            image=image,
        )
        row["status"],row["actual"]=probe.interpret(row,case,inputs)
        rows.append(row)
    (root/"events.jsonl").write_text("\n".join(json.dumps(r,sort_keys=True) for r in rows)+"\n",
                                     encoding="utf8",newline="\n")
    src.save(root/"end.json",dict(
        schedule_sha256=src.digest(root/"schedule.json"),
        frozen_sha256=src.digest(root/"frozen.json"),
        events_sha256=src.digest(root/"events.jsonl"),
        inputs=inputs,
    ))
    return rows


class LinkCodecReplay(unittest.TestCase):
    def test_synthetic_replay_and_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            make_run(root)
            data=codec.verify(root,reviewed=False)
            self.assertEqual(len(data["jobs"]),66)
            self.assertEqual(data["summary"]["peers"],
                             {"coaptic":{"PASS":22},"coap-lite":{"PASS":22},"aiocoap":{"PASS":18,"FAIL":4}})
            self.assertEqual(data["open_parsers"],["go-coap","libcoap"])
            by_case={r["case"]:r["peers"] for r in data["summary"]["matrix"]}
            self.assertEqual(by_case["extension-equals"]["aiocoap"]["verdict"],"FAIL")
            self.assertEqual(by_case["extension-equals"]["aiocoap"]["exits"],[2,2])
            self.assertEqual(by_case["quoted-backslash"]["aiocoap"]["verdict"],"FAIL")
            self.assertEqual(by_case["quoted-backslash"]["aiocoap"]["exits"],[0,0])
            self.assertEqual(by_case["figure"]["go-coap"]["verdict"],"NOT TESTED")
            self.assertEqual(by_case["figure"]["libcoap"]["verdict"],"NOT TESTED")
            self.assertEqual(len(codec.check(data)),64)

    def test_rejects_tampered_receipts_and_events(self):
        def mutate(edit):
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder)
                make_run(root)
                edit(root)
                with self.assertRaises(ValueError):
                    codec.verify(root,reviewed=False)

        def rehash_end(root):
            end=src.read(root/"end.json")
            end["events_sha256"]=src.digest(root/"events.jsonl")
            end["frozen_sha256"]=src.digest(root/"frozen.json")
            end["schedule_sha256"]=src.digest(root/"schedule.json")
            (root/"end.json").write_text(json.dumps(end,indent=2,sort_keys=True)+"\n",encoding="utf8",newline="\n")

        mutate(lambda r:(r/"events.jsonl").write_text("\n".join((r/"events.jsonl").read_text().splitlines()[:-1])+"\n"))

        def flip_status(r):
            lines=[json.loads(x) for x in (r/"events.jsonl").read_text().splitlines()]
            lines[23]["status"]="PASS"
            (r/"events.jsonl").write_text("\n".join(json.dumps(x,sort_keys=True) for x in lines)+"\n")
            rehash_end(r)
        mutate(flip_status)

        def swap_ticket(r):
            lines=[json.loads(x) for x in (r/"events.jsonl").read_text().splitlines()]
            lines[0]["ticket"]=lines[1]["ticket"]
            (r/"events.jsonl").write_text("\n".join(json.dumps(x,sort_keys=True) for x in lines)+"\n")
            rehash_end(r)
        mutate(swap_ticket)

        def invert_time(r):
            lines=[json.loads(x) for x in (r/"events.jsonl").read_text().splitlines()]
            lines[0]["started"],lines[0]["ended"]=lines[0]["ended"],lines[0]["started"]
            (r/"events.jsonl").write_text("\n".join(json.dumps(x,sort_keys=True) for x in lines)+"\n")
            rehash_end(r)
        mutate(invert_time)

        def wrong_image(r):
            lines=[json.loads(x) for x in (r/"events.jsonl").read_text().splitlines()]
            lines[0]["image"]="9"*64
            (r/"events.jsonl").write_text("\n".join(json.dumps(x,sort_keys=True) for x in lines)+"\n")
            rehash_end(r)
        mutate(wrong_image)

        def wrong_stdout_hash(r):
            lines=[json.loads(x) for x in (r/"events.jsonl").read_text().splitlines()]
            lines[0]["stdout_sha256"]="0"*64
            (r/"events.jsonl").write_text("\n".join(json.dumps(x,sort_keys=True) for x in lines)+"\n")
            rehash_end(r)
        mutate(wrong_stdout_hash)

    def test_rejects_tampered_canonical_record(self):
        with tempfile.TemporaryDirectory() as folder:
            data=codec.verify(Path(folder) if make_run(Path(folder)) else Path(folder),reviewed=False)
        for edit in (
            lambda d:d["jobs"][23].__setitem__("status","PASS"),
            lambda d:d["jobs"][0].__setitem__("ticket",d["jobs"][1]["ticket"]),
            lambda d:d["open_parsers"].pop(),
            lambda d:d["summary"]["peers"]["aiocoap"].__setitem__("FAIL",0),
            lambda d:d["jobs"].pop(),
            lambda d:d["jobs"][1].__setitem__("peer","coap-rs"),
        ):
            broken=deepcopy(data)
            edit(broken)
            with self.assertRaises(ValueError):
                codec.check(broken)

    def test_view_separates_codec_from_endpoints_and_exports_csv(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            make_run(root)
            data=codec.verify(root,reviewed=False)
        rows=list(view.trials(data,ledger.entry))
        self.assertEqual(len(rows),68)
        self.assertEqual(len({r["pointer"] for r in rows}),68)
        for row in rows:
            self.assertEqual(row["role"],"codec")
            self.assertEqual(row["client"],"")
            self.assertEqual(row["server"],"")
            self.assertNotEqual(row["subject"],"coap-rs")
        subjects={r["subject"] for r in rows}
        self.assertEqual(subjects,{"coaptic","coap-lite","aiocoap","go-coap","libcoap"})
        csvs=view.exports(data,ledger.csv_text)
        self.assertEqual(set(csvs),set(view.FILES))
        self.assertEqual(len(csvs["link-codec-cases.csv"].splitlines()),1+55)
        self.assertEqual(len(csvs["link-codec.csv"].splitlines()),1+66)
        html=view.render(data,report.table,report.verdict)
        self.assertIn('id="link-codec"',html)
        self.assertEqual(html.count('class="sr">Link codec · '),55)
        self.assertIn('href="link-codec-cases.csv"',html)
        self.assertIn('href="link-codec.csv"',html)
        md="\n".join(view.markdown(data))
        self.assertIn("## Isolated CoRE Link Format decoders",md)
        self.assertIn("| extension-equals | PASS | PASS | FAIL | NOT TESTED | NOT TESTED |",md)
        self.assertIn("| quoted-backslash | PASS | PASS | FAIL | NOT TESTED | NOT TESTED |",md)

    def test_roster_accepts_optional_link_codec_pins(self):
        suite,core=next(iter(report.common.REVIEWED))
        plan=dict(suite=suite,core=core)
        base={k:dict(sha256=v) for k,v in report.REVIEWED_FILES.items()}
        combined=base|{k:dict(sha256=v) for k,v in codec.LINKS.items()}
        report.check_roster(plan,base)
        report.check_roster(plan,combined,link_codec=True)
        with self.assertRaises(ValueError):
            report.check_roster(plan,base,link_codec=True)
        altered=deepcopy(combined)
        altered[codec.LABEL]["sha256"]="0"*64
        with self.assertRaises(ValueError):
            report.check_roster(plan,altered,link_codec=True)
