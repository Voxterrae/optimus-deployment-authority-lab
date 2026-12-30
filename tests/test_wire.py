import json, unittest
from guard import decode_wire

class WireTests(unittest.TestCase):
    def test_37_duplicate_keys_rejected(self):
        self.assertIsNone(decode_wire(b'{"body":{},"key_id":"trusted","key_id":"other","signature":"x"}'))
    def test_38_nested_duplicate_rejected(self):
        self.assertIsNone(decode_wire(b'{"body":{"epoch":1,"epoch":2},"key_id":"x","signature":"x"}'))
    def test_39_oversized_input_rejected(self):
        self.assertIsNone(decode_wire(b"x"*16385))
    def test_40_invalid_utf8_rejected(self):
        self.assertIsNone(decode_wire(b'{"body":"\xff"}'))
    def test_41_nonobject_rejected(self):
        self.assertIsNone(decode_wire(b'[]'))
    def test_42_nonfinite_rejected(self):
        self.assertIsNone(decode_wire(b'{"n":NaN}'))
    def test_43_valid_object_parsed(self):
        parsed=decode_wire(b'{"body":{"epoch":1},"key_id":"x","signature":"x"}')
        self.assertIsInstance(parsed,dict)
        self.assertEqual(parsed["body"],{"epoch":1})
