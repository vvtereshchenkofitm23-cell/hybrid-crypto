"""Автоматичні тести: python -m unittest discover -s tests -v"""
import base64
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hcrypto import asymmetric as A  # noqa: E402
from hcrypto import hybrid as H  # noqa: E402
from hcrypto import symmetric as S  # noqa: E402
from hcrypto.audit import EventLog, summary, verify_chain  # noqa: E402
from hcrypto.errors import (BadPasswordError, IntegrityError, InvalidFormatError,  # noqa: E402
                            InvalidKeyFormatError, KeyPolicyError, KeystoreError, NotRecipientError,
                            SignatureError, ValidationError)

PW = "Unit-Test-2026-pw"


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)


class T1Symmetric(Tmp):
    def test_modes_sizes_bits(self):
        """4 режими × 3 ключі × 5 обсягів: круговий цикл."""
        for mode in S.MODES:
            for bits in (128, 192, 256):
                key = os.urandom(bits // 8)
                for n in (0, 1, 16, 1000, 300_000):
                    with self.subTest(mode=mode, bits=bits, n=n):
                        data = os.urandom(n)
                        self.assertEqual(S.decrypt_bytes(key, S.encrypt_bytes(key, "k", data, mode)), data)

    def test_unique_nonce(self):
        key = os.urandom(32)
        seen = {S.parse_container(S.encrypt_bytes(key, "k", b"same", "gcm"))[0]["nonce"] for _ in range(200)}
        self.assertEqual(len(seen), 200)

    def test_tamper_every_mode(self):
        key = os.urandom(32)
        for mode in S.MODES:
            blob = S.encrypt_bytes(key, "k", b"secret data" * 10, mode)
            for i in (10, len(blob) // 2, len(blob) - 1):
                with self.subTest(mode=mode, i=i):
                    b = bytearray(blob)
                    b[i] ^= 1
                    with self.assertRaises((IntegrityError, InvalidFormatError)):
                        S.decrypt_bytes(key, bytes(b))

    def test_keystore_wrap_and_no_plain_key(self):
        ks = S.SymKeyStore(str(self.d / "ks.json"))
        sk = ks.create("t", PW, 256)
        raw = sk.raw()
        text = (self.d / "ks.json").read_text()
        self.assertNotIn(base64.b64encode(raw).decode(), text)
        self.assertNotIn(raw.hex(), text)
        self.assertEqual(S.SymKeyStore(str(self.d / "ks.json")).unlock("t", PW).raw(), raw)
        with self.assertRaises(BadPasswordError):
            ks.unlock("t", "Wrong-pass-123")

    def test_rotation_policy(self):
        ks = S.SymKeyStore(str(self.d / "ks.json"))
        sk = ks.create("t", PW, 128, max_uses=3)
        blobs = [S.encrypt_with_store(ks, sk, b"x", "gcm")[0] for _ in range(3)]
        self.assertEqual(ks.status(sk.record), "exhausted")
        with self.assertRaises(KeyPolicyError):
            S.encrypt_with_store(ks, sk, b"x", "gcm")
        new = ks.rotate(sk, PW)
        self.assertEqual(sk.record["state"], "retired")
        self.assertEqual(new.record["rotated_from"], sk.key_id)
        self.assertEqual(S.decrypt_with_store(ks, sk, blobs[0]), b"x")       # старі дані читаються
        with self.assertRaises(KeyPolicyError):                               # чужий ключ
            S.decrypt_with_store(ks, new, blobs[0])
        S.encrypt_with_store(ks, new, b"y", "ccm")

    def test_keystore_tamper(self):
        ks = S.SymKeyStore(str(self.d / "ks.json"))
        sk = ks.create("t", PW)
        db = json.loads((self.d / "ks.json").read_text())
        db["keys"][sk.key_id]["uses"] = 0
        db["keys"][sk.key_id]["state"] = "active"
        db["keys"][sk.key_id]["uses"] = 7
        (self.d / "ks.json").write_text(json.dumps(db))
        with self.assertRaises(KeystoreError):
            S.SymKeyStore(str(self.d / "ks.json")).unlock("t", PW)

    def test_validation(self):
        ks = S.SymKeyStore(str(self.d / "ks.json"))
        with self.assertRaises(ValidationError):
            ks.create("t", "short1", 256)
        with self.assertRaises(ValidationError):
            ks.create("t", PW, 512)
        with self.assertRaises(ValidationError):
            S.encrypt_bytes(os.urandom(32), "k", b"x", "ecb")


class T2Asymmetric(Tmp):
    ALGS = ("rsa-2048", "ec-p256", "ec-p384", "x25519", "ed25519")

    def test_pem_roundtrip_and_pbes2(self):
        for alg in self.ALGS:
            with self.subTest(alg=alg):
                k = A.generate(alg)
                info = A.save_keypair(k, str(self.d), alg, PW)
                pem = Path(info["private"]).read_bytes()
                self.assertIn(b"ENCRYPTED PRIVATE KEY", pem)
                k2 = A.load_private(info["private"], PW)
                self.assertEqual(A.kid(k2), A.kid(k))
                self.assertEqual(A.kid(A.load_public(info["public"])), A.kid(k))
                with self.assertRaises(BadPasswordError):
                    A.load_private(info["private"], "Wrong-pass-123")

    def test_encrypt_small(self):
        for alg in ("rsa-2048", "ec-p256", "ec-p521", "x25519"):
            with self.subTest(alg=alg):
                k = A.generate(alg)
                m = A.encrypt_small(k.public_key(), "Привіт, Боб!".encode())
                self.assertEqual(A.decrypt_small(k, m).decode(), "Привіт, Боб!")
        with self.assertRaises(ValidationError):
            A.encrypt_small(A.generate("rsa-2048").public_key(), b"x" * 191)
        with self.assertRaises(InvalidKeyFormatError):
            A.encrypt_small(A.generate("ed25519").public_key(), b"x")

    def test_sign_verify(self):
        for alg in ("rsa-2048", "ec-p256", "ec-p384", "ed25519"):
            with self.subTest(alg=alg):
                k = A.generate(alg)
                s = A.sign(k, b"document")
                self.assertTrue(A.verify(k.public_key(), b"document", s)[0])
                self.assertFalse(A.verify(k.public_key(), b"documenT", s)[0])
                self.assertFalse(A.verify(A.generate(alg).public_key(), b"document", s)[0])

    def test_bad_key_files(self):
        (self.d / "g.pem").write_bytes(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
        (self.d / "t.txt").write_text("hello")
        with self.assertRaises(InvalidKeyFormatError):
            A.load_public(str(self.d / "g.pem"))
        with self.assertRaises(InvalidKeyFormatError):
            A.load_private(str(self.d / "t.txt"), PW)
        with self.assertRaises(ValidationError):
            A.load_public(str(self.d / "missing.pem"))


class T3Hybrid(Tmp):
    def test_multi_recipient_signed(self):
        bob, carol, alice = A.generate("rsa-3072"), A.generate("x25519"), A.generate("ec-p256")
        data = os.urandom(200_000)
        pkg, meta = H.encrypt(data, [bob.public_key(), carol.public_key()], alice)
        for k in (bob, carol):
            out, m = H.decrypt(pkg, k, alice.public_key(), require_signature=True)
            self.assertEqual(out, data)
            self.assertTrue(m["signature"].startswith("дійсний"))
        with self.assertRaises(NotRecipientError):
            H.decrypt(pkg, A.generate("x25519"))
        with self.assertRaises(SignatureError):
            H.decrypt(pkg, bob, A.generate("ec-p256").public_key())

    def test_fresh_key_each_time_and_tamper(self):
        bob = A.generate("rsa-2048")
        p1, _ = H.encrypt(b"same", [bob.public_key()])
        p2, _ = H.encrypt(b"same", [bob.public_key()])
        self.assertNotEqual(H.parse(p1)[0]["recipients"][0]["ek"], H.parse(p2)[0]["recipients"][0]["ek"])
        hl = len(H.parse(p1)[1])
        for i in (hl - 5, hl + 1, len(p1) - 1):
            b = bytearray(p1)
            b[i] ^= 1
            with self.subTest(i=i), self.assertRaises((IntegrityError, InvalidFormatError)):
                H.decrypt(bytes(b), bob)


class T4Log(Tmp):
    def test_log_masking_chain_alerts(self):
        lp = str(self.d / "e.jsonl")
        log = EventLog(lp)
        log.event("sym_encrypt", "OK", alg="AES-256-GCM", password="secret", key="k")
        for _ in range(3):
            log.event("sym_decrypt", "FAIL", error="BadPasswordError")
        log.event("hybrid_decrypt", "FAIL", error="IntegrityError")
        txt = Path(lp).read_text()
        self.assertNotIn("secret", txt)
        self.assertTrue(verify_chain(lp)[0])
        sev = {a[0] for a in summary(lp)["alerts"]}
        self.assertTrue({"HIGH", "MEDIUM"} <= sev)
        lines = txt.splitlines()
        lines[0] = lines[0].replace("AES-256-GCM", "AES-128-GCM")
        Path(lp).write_text("\n".join(lines) + "\n")
        self.assertFalse(verify_chain(lp)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
