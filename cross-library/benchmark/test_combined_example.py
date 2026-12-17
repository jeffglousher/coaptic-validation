"""Do not turn a published framing example into an endpoint or cryptographic result."""
from hashlib import sha256
import unittest

import combined_example as example
import wire


class CombinedFraming(unittest.TestCase):
    def test_published_components(self):
        frame=example.compose()
        self.assertEqual(sha256(frame).hexdigest(),"73f2927e9ee8dfef99593ef16969668a4cc5d9d49ed053ca7c68074a8995cc42")
        row=example.inspect(frame)
        self.assertEqual([row[k] for k in ("bytes","payload_offset","message_bytes","oscore_offset","ciphertext_bytes")],
                         [46,14,19,33,13])
        self.assertEqual((row["partial_iv"],row["kid"]),(0,"01"))
        self.assertNotIn("verdict",row)
        for output in (example.render(row),"\n".join(example.markdown(row))):
            self.assertIn("twenty original combined directions remain untested",output)
            self.assertIn("combined-example.csv",output)
            self.assertIn("#rfc9668-644",output)
            self.assertIn("#rfc9668-661",output)

    def test_counterexamples(self):
        frame=example.compose()
        for i in range(len(frame)):
            for byte in (1,2,4,8,16,32,64,128):
                with self.assertRaises((ValueError,wire.Mismatch)):
                    example.inspect(frame[:i]+bytes([frame[i]^byte])+frame[i+1:])
            with self.assertRaises((ValueError,wire.Mismatch)):
                example.inspect(frame[:i])
        for altered in (frame+b"\0",frame[:12]+frame[13:],frame[:12]+b"\xc1\x00"+frame[13:],
                        frame[:13]+b"\x00"+frame[13:],frame[:14]+b"\x01"+frame[14:],
                        frame[:14]+frame[33:]+frame[14:33]):
            with self.assertRaises((ValueError,wire.Mismatch)):
                example.inspect(altered)
