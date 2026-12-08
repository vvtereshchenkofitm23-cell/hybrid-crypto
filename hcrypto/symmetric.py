"""Симетричне шифрування AES (завдання 1).

Ключі
    * ключ AES генерується CSPRNG (secrets.token_bytes → os.urandom);
    * у keystore.json він зберігається лише обгорнутим: KEK = scrypt(пароль, salt 16 Б),
      wrapped = AES-256-GCM(KEK, nonce, ключ, AAD = незмінні метадані ключа);
    * змінні поля (uses, state) захищені HMAC від ключа, похідного від самого ключа AES;
    * ротація: ліміт використань, максимальний вік, команда rotate (старий ключ -> retired).

Режими (інтерфейс вибору — словник MODES, функції encrypt/decrypt)
    gcm       AES-GCM, nonce 12 Б, тег 16 Б (AEAD)
    ccm       AES-CCM, nonce 11 Б, тег 16 Б (AEAD)
    cbc-hmac  AES-CBC + PKCS#7 + HMAC-SHA256 (encrypt-then-MAC)
    ctr-hmac  AES-CTR + HMAC-SHA256 (encrypt-then-MAC)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import config as C
from .errors import (BadPasswordError, IntegrityError, InvalidFormatError, KeyPolicyError,
                     KeystoreError, ValidationError)

MAGIC = b"HCS1"


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s) -> bytes:
    try:
        return base64.b64decode(str(s), validate=True)
    except Exception:
        raise InvalidFormatError("некоректне base64-поле") from None


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


# ---------------------------------------------------------------------------
# Режими AES
# ---------------------------------------------------------------------------
def _subkeys(key: bytes, mode: str) -> tuple[bytes, bytes]:
    """Окремі ключі шифрування і HMAC з одного ключа (HKDF), щоб не використовувати ключ двічі."""
    okm = HKDF(hashes.SHA256(), len(key) + 32, salt=None, info=b"hcrypto/v1|" + mode.encode()).derive(key)
    return okm[: len(key)], okm[len(key):]


class _Mode:
    name = ""
    title = ""
    nonce_len = 12
    overhead_tag = 16

    def encrypt(self, key, nonce, pt, aad) -> bytes: ...
    def decrypt(self, key, nonce, ct, aad) -> bytes: ...


class _GCM(_Mode):
    name, title, nonce_len = "gcm", "AES-GCM (AEAD)", 12

    def encrypt(self, key, nonce, pt, aad):
        return AESGCM(key).encrypt(nonce, pt, aad)

    def decrypt(self, key, nonce, ct, aad):
        try:
            return AESGCM(key).decrypt(nonce, ct, aad)
        except InvalidTag:
            raise IntegrityError("тег GCM не збігся — дані/заголовок змінено або ключ не той") from None


class _CCM(_Mode):
    name, title, nonce_len = "ccm", "AES-CCM (AEAD)", 11

    def encrypt(self, key, nonce, pt, aad):
        return AESCCM(key, tag_length=16).encrypt(nonce, pt, aad)

    def decrypt(self, key, nonce, ct, aad):
        try:
            return AESCCM(key, tag_length=16).decrypt(nonce, ct, aad)
        except InvalidTag:
            raise IntegrityError("тег CCM не збігся — дані/заголовок змінено або ключ не той") from None


class _EtM(_Mode):
    """encrypt-then-MAC: HMAC-SHA256(AAD || шифртекст) перевіряється ДО розшифрування."""
    overhead_tag = 32

    def _cipher(self, k, nonce): ...

    def _pad(self, pt):
        return pt

    def _unpad(self, pt):
        return pt

    def encrypt(self, key, nonce, pt, aad):
        ek, mk = _subkeys(key, self.name)
        e = self._cipher(ek, nonce).encryptor()
        ct = e.update(self._pad(pt)) + e.finalize()
        return ct + hmac.new(mk, aad + ct, hashlib.sha256).digest()

    def decrypt(self, key, nonce, ct, aad):
        if len(ct) < 32:
            raise InvalidFormatError("контейнер обрізано")
        ek, mk = _subkeys(key, self.name)
        body, tag = ct[:-32], ct[-32:]
        if not hmac.compare_digest(hmac.new(mk, aad + body, hashlib.sha256).digest(), tag):
            raise IntegrityError("HMAC-SHA256 не збігся — дані/заголовок змінено або ключ не той")
        d = self._cipher(ek, nonce).decryptor()
        return self._unpad(d.update(body) + d.finalize())


class _CBC(_EtM):
    name, title, nonce_len = "cbc-hmac", "AES-CBC + HMAC-SHA256", 16

    def _cipher(self, k, iv):
        return Cipher(algorithms.AES(k), modes.CBC(iv))

    def _pad(self, pt):
        p = padding.PKCS7(128).padder()
        return p.update(pt) + p.finalize()

    def _unpad(self, pt):
        try:
            u = padding.PKCS7(128).unpadder()
            return u.update(pt) + u.finalize()
        except ValueError:
            raise InvalidFormatError("некоректний паддинг") from None


class _CTR(_EtM):
    name, title, nonce_len = "ctr-hmac", "AES-CTR + HMAC-SHA256", 16

    def _cipher(self, k, nonce):
        return Cipher(algorithms.AES(k), modes.CTR(nonce))


MODES: dict[str, _Mode] = {m.name: m for m in (_GCM(), _CCM(), _CBC(), _CTR())}


def get_mode(name: str) -> _Mode:
    m = MODES.get((name or "").lower())
    if not m:
        raise ValidationError(f"невідомий режим '{name}'. Доступні: {', '.join(MODES)}")
    return m


# ---------------------------------------------------------------------------
# Контейнер: MAGIC | u16 довжина заголовка | заголовок JSON | шифртекст+тег
# ---------------------------------------------------------------------------
def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, sort_keys=True, separators=(",", ":")).encode()
    return MAGIC + struct.pack(">H", len(blob)) + blob


def parse_container(blob: bytes) -> tuple[dict, bytes, bytes]:
    if len(blob) < 6 or blob[:4] != MAGIC:
        raise InvalidFormatError("дані не є контейнером hcrypto (невірний MAGIC)")
    (n,) = struct.unpack(">H", blob[4:6])
    if 6 + n > len(blob):
        raise InvalidFormatError("контейнер обрізано (заголовок)")
    try:
        h = json.loads(blob[6:6 + n])
    except Exception:
        raise InvalidFormatError("заголовок не є JSON") from None
    for k in ("v", "mode", "key_id", "key_bits", "nonce"):
        if k not in h:
            raise InvalidFormatError(f"у заголовку немає поля {k}")
    return h, blob[: 6 + n], blob[6 + n:]


def encrypt_bytes(key: bytes, key_id: str, data: bytes, mode: str = "gcm") -> bytes:
    m = get_mode(mode)
    if len(key) * 8 not in C.AES_KEY_BITS:
        raise ValidationError("довжина ключа AES має бути 128/192/256 біт")
    nonce = secrets.token_bytes(m.nonce_len)          # IV/nonce — завжди новий випадковий
    h = {"v": 1, "alg": f"AES-{len(key) * 8}", "mode": m.name, "key_id": key_id,
         "key_bits": len(key) * 8, "nonce": b64(nonce)}
    head = _pack_header(h)
    return head + m.encrypt(key, nonce, data, head)   # заголовок — AAD / під HMAC


def decrypt_bytes(key: bytes, blob: bytes) -> bytes:
    h, head, body = parse_container(blob)
    m = get_mode(h["mode"])
    if h["key_bits"] != len(key) * 8:
        raise IntegrityError("розмір ключа не відповідає контейнеру")
    return m.decrypt(key, unb64(h["nonce"]), body, head)


# ---------------------------------------------------------------------------
# Сховище ключів і ротація
# ---------------------------------------------------------------------------
IMMUTABLE = ("key_id", "label", "bits", "created_at", "expires_at", "max_uses", "kdf")


def check_password(pw: str) -> None:
    if len(pw) < C.PASSWORD_MIN_LEN:
        raise ValidationError(f"пароль має містити щонайменше {C.PASSWORD_MIN_LEN} символів")
    if not re.search(r"\d", pw) or not re.search(r"[^\W\d_]", pw):
        raise ValidationError("пароль має містити літери й цифри")


def _kek(password: str, salt: bytes, kdf: dict) -> bytes:
    return Scrypt(salt=salt, length=32, n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(password.encode())


@dataclass
class SymKey:
    record: dict
    key: bytearray

    @property
    def key_id(self):
        return self.record["key_id"]

    @property
    def bits(self):
        return self.record["bits"]

    def raw(self) -> bytes:
        if not self.key:
            raise KeyPolicyError("ключ видалено з пам'яті")
        return bytes(self.key)

    def wipe(self):
        for i in range(len(self.key)):
            self.key[i] = 0
        self.key = bytearray()


class SymKeyStore:
    def __init__(self, path: str = C.KEYSTORE_PATH):
        self.path = path
        self.db = {"format": "hcrypto-keystore/1", "keys": {}}
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.db = json.load(f)
            except (OSError, json.JSONDecodeError):
                raise KeystoreError("keystore.json пошкоджено") from None

    def save(self):
        d = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(prefix=".ks.", dir=d)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    # -- статус і політика ротації ---------------------------------------
    @staticmethod
    def status(rec: dict) -> str:
        if rec["state"] in ("retired", "revoked"):
            return rec["state"]
        if rec["uses"] >= rec["max_uses"]:
            return "exhausted"
        if _now() >= datetime.fromisoformat(rec["expires_at"]):
            return "expired"
        if rec["uses"] >= C.KEY_WARN_RATIO * rec["max_uses"] or \
                _now() >= datetime.fromisoformat(rec["expires_at"]) - timedelta(days=3):
            return "rotate-soon"
        return "active"

    def keys(self):
        return list(self.db["keys"].values())

    def find(self, ref: str) -> dict:
        ks = self.db["keys"]
        if ref in ks:
            return ks[ref]
        hits = [k for k in ks.values() if k["label"] == ref and k["state"] == "active"] or \
               [k for k in ks.values() if k["label"] == ref or k["key_id"].startswith(ref)]
        if not hits:
            raise KeystoreError(f"ключ '{ref}' не знайдено")
        return hits[-1]

    @staticmethod
    def _mac(raw: bytes, rec: dict) -> str:
        mk = HKDF(hashes.SHA256(), 32, None, b"hcrypto/v1|keystore-mac").derive(raw)
        body = {k: v for k, v in rec.items() if k != "mac"}
        return b64(hmac.new(mk, json.dumps(body, sort_keys=True, ensure_ascii=False).encode(), hashlib.sha256).digest())

    @staticmethod
    def _aad(rec: dict) -> bytes:
        return json.dumps({k: rec[k] for k in IMMUTABLE}, sort_keys=True, ensure_ascii=False).encode()

    def _commit(self, sk: SymKey):
        sk.record["mac"] = self._mac(sk.raw(), sk.record)
        self.db["keys"][sk.key_id] = sk.record
        self.save()

    def create(self, label: str, password: str, bits: int = C.DEFAULT_AES_BITS,
               max_uses: int = C.KEY_MAX_USES, max_age_days: int = C.KEY_MAX_AGE_DAYS) -> SymKey:
        check_password(password)
        if bits not in C.AES_KEY_BITS:
            raise ValidationError("розмір ключа AES: 128, 192 або 256 біт")
        if not 1 <= max_uses <= 10 ** 6 or not 1 <= max_age_days <= 3650:
            raise ValidationError("max_uses / max_age поза межами")
        raw = secrets.token_bytes(bits // 8)            # CSPRNG
        salt = secrets.token_bytes(C.SALT_BYTES)        # випадковий salt для KDF
        nonce = secrets.token_bytes(12)
        now = _now()
        rec = {
            "key_id": secrets.token_hex(6), "label": label, "bits": bits,
            "created_at": now.isoformat(), "expires_at": (now + timedelta(days=max_age_days)).isoformat(),
            "max_uses": max_uses,
            "kdf": {"name": "scrypt", "n": C.SCRYPT_N, "r": C.SCRYPT_R, "p": C.SCRYPT_P},
            "salt": b64(salt), "wrap": "AES-256-GCM", "wrap_nonce": b64(nonce),
            "uses": 0, "state": "active", "replaced_by": None, "rotated_from": None,
        }
        rec["wrapped_key"] = b64(AESGCM(_kek(password, salt, rec["kdf"])).encrypt(nonce, raw, self._aad(rec)))
        sk = SymKey(rec, bytearray(raw))
        self._commit(sk)
        return sk

    def unlock(self, ref: str, password: str) -> SymKey:
        rec = self.find(ref)
        if rec["kdf"].get("n", 0) < C.SCRYPT_MIN_N:
            raise KeystoreError("параметри KDF занижено — запис змінено")
        kek = _kek(password, unb64(rec["salt"]), rec["kdf"])
        try:
            raw = AESGCM(kek).decrypt(unb64(rec["wrap_nonce"]), unb64(rec["wrapped_key"]), self._aad(rec))
        except InvalidTag:
            raise BadPasswordError(f"неправильний пароль до ключа {rec['key_id']} (або змінено його метадані)") from None
        if not hmac.compare_digest(self._mac(raw, rec), rec.get("mac", "")):
            raise KeystoreError(f"поля запису {rec['key_id']} змінено поза застосунком")
        return SymKey(rec, bytearray(raw))

    def use_for_encryption(self, sk: SymKey) -> str:
        st = self.status(sk.record)
        if st not in ("active", "rotate-soon"):
            raise KeyPolicyError(f"ключ {sk.key_id} має статус '{st}': потрібна ротація (rotate)")
        sk.record["uses"] += 1
        sk.record["last_used"] = _now().isoformat()
        self._commit(sk)
        return self.status(sk.record)

    def rotate(self, sk: SymKey, password: str, bits: int | None = None) -> SymKey:
        new = self.create(sk.record["label"], password, bits or sk.bits, sk.record["max_uses"],
                          (datetime.fromisoformat(sk.record["expires_at"]) -
                           datetime.fromisoformat(sk.record["created_at"])).days)
        new.record["rotated_from"] = sk.key_id
        self._commit(new)
        sk.record["state"] = "retired"
        sk.record["replaced_by"] = new.key_id
        self._commit(sk)
        return new

    def revoke(self, sk: SymKey):
        sk.record["state"] = "revoked"
        self._commit(sk)


def encrypt_with_store(store: SymKeyStore, sk: SymKey, data: bytes, mode: str) -> tuple[bytes, str]:
    get_mode(mode)
    st = store.use_for_encryption(sk)
    return encrypt_bytes(sk.raw(), sk.key_id, data, mode), st


def decrypt_with_store(store: SymKeyStore, sk: SymKey, blob: bytes) -> bytes:
    h, _, _ = parse_container(blob)
    if h["key_id"] != sk.key_id:
        raise KeyPolicyError(f"контейнер зашифровано ключем {h['key_id']}, а не {sk.key_id}")
    if sk.record["state"] == "revoked":
        raise KeyPolicyError(f"ключ {sk.key_id} відкликано")
    return decrypt_bytes(sk.raw(), blob)
