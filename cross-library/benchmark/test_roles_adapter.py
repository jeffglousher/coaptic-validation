"""Keep revised adapter builds distinct from sealed acquisition identities."""
import unittest

import roles_adapter_build as adapter
import roles_token_directions as run
import roles_token_evidence as evidence
import roles_reset
from test_progress import get


class TestErrorHandling(unittest.TestCase):
    def test_change_is_limited(self):
        src = (adapter.src.SUITE/adapter.FIXTURE).read_text(encoding="utf8")
        self.assertEqual(src.count(adapter.NEW),1)
        original = src.replace(adapter.NEW,adapter.OLD)
        adapter.check_delta(original,src)
        with self.assertRaises(ValueError):
            adapter.check_delta(original,src+" ")
        from hashlib import sha256
        self.assertEqual(sha256(original.encode()).hexdigest(),evidence.pairs.prior.ORIGINAL_CLIENT)

    def test_seals(self):
        self.assertEqual(run.FIRST,evidence.OBSERVER)
        self.assertEqual(run.FIRST_PIN,evidence.DIRECTIONS)
        with self.assertRaisesRegex(ValueError,"frozen"):
            run.verify(None,dict(observer=run.FIRST),"0"*64,None)
        with self.assertRaisesRegex(ValueError,"first Reset"):
            roles_reset.verify(None,dict(observer=roles_reset.FIRST),"0"*64,None)

    def test_no_adapter_transfer(self):
        wide = evidence.pairs.prior
        old = get("wide-1")
        old["sources"][wide.CLIENT_SOURCE]=adapter.code_hash(adapter.src.SUITE/adapter.FIXTURE)
        with self.assertRaisesRegex(ValueError,"profile inputs"):
            wide.verify(old)

    def test_arms(self):
        import roles_adapter_run as arms
        self.assertEqual(len(arms.SCHEDULE),80)
        for i in range(40):
            left,right = arms.SCHEDULE[i*2:i*2+2]
            self.assertEqual(left[1:],right[1:])
            self.assertEqual((left[0],right[0]),adapter.ARMS if i%2==0 else adapter.ARMS[::-1])
        self.assertEqual(len(set(arms.SCHEDULE)),80)

    def test_error_does_not_grant_service(self):
        from roles_adapter_run import answer,RESET
        from test_roles_token_pairs import sample,frame
        from test_roles_reset import row
        reset = b"\x70\x00\x00\x0f"
        r=sample()
        r["events"][1]=frame("server",reset,150,reset)
        r.update(exit=4,arm="revised")
        r["output"]["stdout"]="ERROR Reset\n"
        self.assertEqual(answer(r)["service"],"PARTIAL")
        self.assertEqual(answer(r)["adapter"],"reported Reset")
        with self.assertRaises(ValueError):
            answer(dict(r,arm="original"))
        r["output"]["first"]=1
        with self.assertRaises(ValueError):
            answer(r)
        log = b"thread 'main' panicked at path/coaptic-extended.rs:107:4:\nGET result: Reset\n"
        with self.assertRaisesRegex(ValueError,"old error branch"):
            answer(dict(row(),server=RESET,arm="revised"),[b"",log])
        with self.assertRaisesRegex(ValueError,"typed error"):
            answer(dict(row(),exit=4,server=RESET,arm="original"),[b"ERROR Reset\n",b""])
        d = answer(dict(row(),exit=4,server=RESET,arm="revised"),[b"ERROR Reset\n",b""])
        self.assertEqual(d["adapter"],"reported Reset")
        self.assertEqual(d["service"],"NOT TESTED")

    def test_reset_event_reuse_despite_new_process_time(self):
        from roles_adapter_run import remember_reset
        from test_roles_reset import row
        old = row()
        copied = dict(old,ns=old["ns"]+100)
        seen = set()
        remember_reset(old["events"],seen)
        with self.assertRaisesRegex(ValueError,"copied Reset events"):
            remember_reset(copied["events"],seen)
        remember_reset([dict(old["events"][0],at=25)],seen)
        remember_reset([],seen)
        remember_reset([],seen)
