
import hashlib
import json
import unittest

from lab_algorithms import HASHES, Payload, Step, dh_exchange, dss_sign, dss_verify, generate_keys, run_pipeline
from lab_ciphers import des_block, des_cbc, des_round_keys, sdes
from lab_files import FILE_MODES, encrypt_file, open_package


class CipherTests(unittest.TestCase):
    def test_des_known_answer_and_round_keys(self):
        keys = des_round_keys(bytes.fromhex("133457799BBCDFF1"))
        self.assertEqual(len(keys), 16)
        self.assertEqual(keys[0], 0x1B02EFFC7072)
        self.assertEqual(keys[-1], 0xCB3D8B0E17F5)
        self.assertEqual(des_block(0x0123456789ABCDEF, keys), 0x85E813540F0AB405)
        self.assertEqual(des_block(0x85E813540F0AB405, reversed(keys)), 0x0123456789ABCDEF)

    def test_sdes_known_answer(self):
        key = 0b1010000010
        self.assertEqual(sdes(b"\xd7", key), b"\xa8")
        self.assertEqual(sdes(b"\xa8", key, decrypt=True), b"\xd7")

    def test_des_cbc_handles_empty_aligned_and_binary(self):
        key = bytes.fromhex("133457799BBCDFF1")
        for data in (b"", b"a" * 8, bytes(range(256))):
            with self.subTest(length=len(data)):
                self.assertEqual(des_cbc(des_cbc(data, key), key, decrypt=True), data)


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = {name: generate_keys(name)[0] for name in ("DES", "RSA", "DSS", "DH")}

    def test_rsa_decimal_encrypt_decrypt(self):
        start = Payload(b"12345", self.keys)
        encrypted = Step("RSA", "Encrypt").apply(start)
        self.assertEqual(Step("RSA", "Decrypt").apply(encrypted).data, start.data)

    def test_dh_matches_on_both_sides(self):
        key = self.keys["DH"]
        exchange = dh_exchange(key)
        self.assertEqual(exchange["shared"], pow(exchange["A"], key["b"], key["p"]))

    def test_hash_algorithms(self):
        for name, algorithm in HASHES.items():
            with self.subTest(algorithm=name):
                start = Payload(b"abc", {})
                self.assertEqual(Step(name, "Hash").apply(start).data, hashlib.new(algorithm, b"abc").digest())

    def test_signature_with_public_key_and_changed_message(self):
        key = self.keys["DSS"]
        signature = dss_sign(b"abc", key)
        self.assertTrue(dss_verify(b"abc", signature, {"y": key["y"]}))
        self.assertFalse(dss_verify(b"abd", signature, {"y": key["y"]}))

    def test_pipeline_passes_digest_to_signature_and_logs_both_steps(self):
        start = Payload(b"abc", self.keys)
        result = run_pipeline(start, [Step("SHA-256", "Hash"), Step("DSS", "Sign")])
        self.assertEqual(len(result.trace), 2)
        self.assertTrue(dss_verify(hashlib.sha256(start.data).digest(), result.metadata["signature"], self.keys["DSS"]))
        with self.assertRaisesRegex(ValueError, "at least two"):
            run_pipeline(start, [Step("SHA-256", "Hash")])

    def test_dh_supplies_des_key_and_des_hash_retains_ciphertext(self):
        start = Payload(b"abc", {"DH": self.keys["DH"]})
        result = run_pipeline(start, [Step("DH", "Exchange"), Step("DES", "Encrypt"), Step("SHA-1", "Hash")], True)
        ciphertext = bytes.fromhex(result.metadata["ciphertext"])
        self.assertEqual(result.data, hashlib.sha1(ciphertext).digest())
        self.assertEqual(des_cbc(ciphertext, bytes.fromhex(result.keys["DES"]["key"]), True), b"abc")
        self.assertEqual(sum(line.startswith("Round") for line in result.trace), 16)

    def test_file_modes_round_trip_and_integrity(self):
        original = bytes(range(256)) * 2
        for mode in FILE_MODES:
            with self.subTest(mode=mode):
                raw = encrypt_file(original, "original.bin", mode, self.keys)
                self.assertEqual(open_package(raw, self.keys, decrypt=False), ("original.bin", None, mode))
                self.assertEqual(open_package(raw, self.keys, decrypt=True), ("original.bin", original, mode))
                altered = json.loads(raw)
                altered["contents"]["filename"] = "modified.bin"
                with self.assertRaisesRegex(ValueError, "Integrity check failed"):
                    open_package(json.dumps(altered), self.keys, decrypt=True)

    def test_hybrid_supplies_no_des_key_and_rejects_wrong_rsa_key(self):
        key = self.keys["RSA"]
        raw = encrypt_file(b"hello", "hello.txt", "RSA + DES", {"RSA": {"n": key["n"], "e": key["e"]}})
        self.assertIn("wrapped_key", json.loads(raw)["contents"])
        self.assertEqual(open_package(raw, {"RSA": {"n": key["n"], "d": key["d"]}}, decrypt=True)[1], b"hello")
        wrong_key, _ = generate_keys("RSA")
        with self.assertRaises(ValueError):
            open_package(raw, {"RSA": wrong_key}, decrypt=True)

    def test_corrupted_package_reports_an_error(self):
        with self.assertRaisesRegex(ValueError, "Invalid or corrupted"):
            open_package(b"{", self.keys, decrypt=True)
