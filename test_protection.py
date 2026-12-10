import tempfile
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidTag
from file_protection import protect, restore, process


class ProtectionTests(unittest.TestCase):
    password = 'Demo-Passphrase-42!'

    def test_round_trip(self):
        data = b'Fictional test data\x00\xff'
        self.assertEqual(restore(protect(data, self.password), self.password), data)

    def test_wrong_password(self):
        with self.assertRaises(InvalidTag):
            restore(protect(b'demo', self.password), 'Wrong-demo-password')

    def test_tampering(self):
        blob = bytearray(protect(b'demo', self.password))
        blob[-1] ^= 1
        with self.assertRaises(InvalidTag):
            restore(bytes(blob), self.password)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp)/'source.txt', Path(tmp)/'output.enc'
            source.write_bytes(b'demo')
            dest.write_bytes(b'existing')
            with self.assertRaises(ValueError):
                process('encrypt', source, dest, self.password)
            self.assertEqual(dest.read_bytes(), b'existing')
            self.assertEqual(source.read_bytes(), b'demo')

    def test_random_salt_nonce(self):
        self.assertNotEqual(protect(b'demo', self.password), protect(b'demo', self.password))


if __name__ == '__main__':
    unittest.main()
