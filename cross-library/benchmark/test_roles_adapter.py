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
