"""Асиметрична криптографія (завдання 2): RSA та ECC.

    rsa-2048/3072/4096  шифрування RSA-OAEP(SHA-256), підпис RSA-PSS(SHA-256)
    ec-p256/p384/p521   шифрування ECIES (ECDH + HKDF-SHA256 + AES-256-GCM), підпис ECDSA
    x25519              шифрування ECIES на X25519 (лише обмін ключами, без підпису)
    ed25519             підпис EdDSA (без шифрування)

Приватний ключ зберігається у PEM PKCS#8 «ENCRYPTED PRIVATE KEY» (PBES2:
PBKDF2-HMAC-SHA256 600 000 ітерацій + AES-256-CBC). Бібліотека cryptography за
замовчуванням ставить лише 2048 ітерацій, тому структуру PBES2 сформовано вручну —
вона сумісна з OpenSSL (openssl pkey -in key.pem).
Публічний ключ — PEM SubjectPublicKeyInfo, додатково OpenSSH і відбиток SHA-256.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, padding as sympad, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import config as C
from .errors import (BadPasswordError, IntegrityError, InvalidFormatError, InvalidKeyFormatError,
                     ValidationError)

CURVES = {"p256": ec.SECP256R1, "p384": ec.SECP384R1, "p521": ec.SECP521R1}
CURVE_HASH = {"secp256r1": hashes.SHA256, "secp384r1": hashes.SHA384, "secp521r1": hashes.SHA512}
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


# ---------------------------------------------------------------------------
# Генерація та опис ключів
# ---------------------------------------------------------------------------
def generate(alg: str):
    alg = alg.lower()
    if alg not in C.KEY_ALGS:
        raise ValidationError(f"алгоритм ключа: {', '.join(C.KEY_ALGS)}")
    kind, _, param = alg.partition("-")
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=int(param))
    if kind == "ec":
        return ec.generate_private_key(CURVES[param]())
    if kind == "x25519":
        return x25519.X25519PrivateKey.generate()
    return ed25519.Ed25519PrivateKey.generate()


def describe(key) -> dict:
    """Назва алгоритму, розмір і можливості ключа (приватного або публічного)."""
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, rsa.RSAPublicKey):
        return {"alg": f"RSA-{pub.key_size}", "family": "rsa", "bits": pub.key_size,
                "encrypt": "RSA-OAEP-SHA256", "sign": "RSA-PSS-SHA256",
                "max_plain": pub.key_size // 8 - 2 * 32 - 2}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        name = pub.curve.name
        return {"alg": f"EC-{name}", "family": "ec", "bits": pub.curve.key_size,
                "encrypt": "ECIES(ECDH+HKDF+AES-256-GCM)",
                "sign": f"ECDSA-{CURVE_HASH[name]().name.upper()}", "max_plain": None}
    if isinstance(pub, x25519.X25519PublicKey):
        return {"alg": "X25519", "family": "x25519", "bits": 255,
                "encrypt": "ECIES(X25519+HKDF+AES-256-GCM)", "sign": None, "max_plain": None}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"alg": "Ed25519", "family": "ed25519", "bits": 255, "encrypt": None,
                "sign": "Ed25519", "max_plain": None}
    raise InvalidKeyFormatError("непідтримуваний тип ключа")


def public_der(pub) -> bytes:
    return pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def fingerprint(key) -> str:
    pub = key if _is_public(key) else key.public_key()
    return "SHA256:" + base64.b64encode(hashlib.sha256(public_der(pub)).digest()).decode().rstrip("=")


def kid(key) -> str:
    pub = key.public_key() if not _is_public(key) else key
    return hashlib.sha256(public_der(pub)).hexdigest()[:16]


def _is_public(k) -> bool:
    return isinstance(k, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey, x25519.X25519PublicKey,
                          ed25519.Ed25519PublicKey))


# ---------------------------------------------------------------------------
# PEM: зашифрований приватний ключ (PBES2 вручну), публічний ключ, OpenSSH
# ---------------------------------------------------------------------------
def _len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(t, v):
    return bytes([t]) + _len(len(v)) + v


def _seq(*a):
    return _tlv(0x30, b"".join(a))


def _int(n):
    return _tlv(0x02, n.to_bytes((n.bit_length() + 8) // 8, "big"))


def _oid(dotted):
    p = [int(x) for x in dotted.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for x in p[2:]:
        enc = [x & 0x7F]
        x >>= 7
        while x:
            enc.append(0x80 | (x & 0x7F))
            x >>= 7
        out += bytes(reversed(enc))
    return _tlv(0x06, out)


def _pem(label: str, der: bytes) -> bytes:
    b = base64.b64encode(der).decode()
    return (f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64))
            + f"\n-----END {label}-----\n").encode()


def private_pem(priv, password: str, iterations: int = C.PEM_PBKDF2_ITERATIONS) -> bytes:
    if len(password) < C.PASSWORD_MIN_LEN:
        raise ValidationError(f"пароль до приватного ключа — щонайменше {C.PASSWORD_MIN_LEN} символів")
    der = priv.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(16)
    k = PBKDF2HMAC(hashes.SHA256(), 32, salt, iterations).derive(password.encode())
    p = sympad.PKCS7(128).padder()
    ct = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor().update(p.update(der) + p.finalize())
    alg = _seq(_oid("1.2.840.113549.1.5.13"),                                   # PBES2
               _seq(_seq(_oid("1.2.840.113549.1.5.12"),                          # PBKDF2
                         _seq(_tlv(0x04, salt), _int(iterations),
                              _seq(_oid("1.2.840.113549.2.9"), b"\x05\x00"))),   # hmacWithSHA256
                    _seq(_oid("2.16.840.1.101.3.4.1.42"), _tlv(0x04, iv))))      # aes256-CBC
    return _pem("ENCRYPTED PRIVATE KEY", _seq(alg, _tlv(0x04, ct)))


def public_pem(key) -> bytes:
    pub = key if _is_public(key) else key.public_key()
    return pub.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


def public_openssh(key) -> str | None:
    pub = key if _is_public(key) else key.public_key()
    if isinstance(pub, x25519.X25519PublicKey):
        return None
    return pub.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()


def save_keypair(priv, directory: str, name: str, password: str) -> dict:
    os.makedirs(directory, exist_ok=True)
    pp, pubp = os.path.join(directory, f"{name}_priv.pem"), os.path.join(directory, f"{name}_pub.pem")
    with open(pp, "wb") as f:
        f.write(private_pem(priv, password))
    try:
        os.chmod(pp, 0o600)
    except OSError:
        pass
    with open(pubp, "wb") as f:
        f.write(public_pem(priv))
    ssh = public_openssh(priv)
    if ssh:
        with open(os.path.join(directory, f"{name}_pub.ssh"), "w") as f:
            f.write(ssh + f" {name}\n")
    return {"private": pp, "public": pubp, "fingerprint": fingerprint(priv.public_key()), **describe(priv)}


def _read(path: str) -> bytes:
    if not os.path.isfile(path):
        raise ValidationError(f"файл ключа не знайдено: {path}")
    if os.path.getsize(path) > 64 * 1024:
        raise InvalidKeyFormatError("файл завеликий для ключа")
    with open(path, "rb") as f:
        return f.read()


def load_private(path: str, password: str):
    data = _read(path)
    if b"PUBLIC KEY" in data and b"PRIVATE KEY" not in data:
        raise InvalidKeyFormatError("очікувався приватний ключ, а файл містить публічний")
    if b"-----BEGIN" not in data:
        raise InvalidKeyFormatError("файл не є PEM (немає заголовка -----BEGIN)")
    try:
        key = ser.load_pem_private_key(data, password=password.encode() if password else None)
    except TypeError:
        raise BadPasswordError("приватний ключ зашифровано: потрібен пароль") from None
    except ValueError as e:
        if "password" in str(e).lower() or "decrypt" in str(e).lower():
            raise BadPasswordError("неправильний пароль до приватного ключа") from None
        raise InvalidKeyFormatError("пошкоджений або непідтримуваний PEM приватного ключа") from None
    _validate(key)
    return key


def load_public(path: str):
    data = _read(path)
    if b"PRIVATE KEY" in data:
        raise InvalidKeyFormatError("очікувався публічний ключ, а файл містить приватний — не передавайте його!")
    try:
        if data.startswith(b"ssh-") or data.startswith(b"ecdsa-"):
            key = ser.load_ssh_public_key(data.split(b"\n")[0])
        else:
            key = ser.load_pem_public_key(data)
    except Exception:
        raise InvalidKeyFormatError("пошкоджений або непідтримуваний публічний ключ (PEM/OpenSSH)") from None
    _validate(key)
    return key


def _validate(key):
    d = describe(key)
    if d["family"] == "rsa" and d["bits"] < C.RSA_MIN_BITS:
        raise InvalidKeyFormatError(f"RSA-{d['bits']} заслабкий (мінімум {C.RSA_MIN_BITS} біт)")
    pub = key if _is_public(key) else key.public_key()
    if isinstance(pub, rsa.RSAPublicKey) and pub.public_numbers().e != 65537:
        raise InvalidKeyFormatError("нестандартна публічна експонента RSA")


# ---------------------------------------------------------------------------
# Шифрування невеликих повідомлень
# ---------------------------------------------------------------------------
def _ecdh(priv, peer):
    return priv.exchange(ec.ECDH(), peer) if isinstance(priv, ec.EllipticCurvePrivateKey) else priv.exchange(peer)


def _ecies_key(shared: bytes, epk: bytes, rkid: str, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=epk, info=info + rkid.encode()).derive(shared)


def ephemeral_for(pub):
    if isinstance(pub, x25519.X25519PublicKey):
        e = x25519.X25519PrivateKey.generate()
        return e, e.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    e = ec.generate_private_key(pub.curve)
    return e, e.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)


def load_ephemeral(priv, epk: bytes):
    try:
        if isinstance(priv, x25519.X25519PrivateKey):
            return x25519.X25519PublicKey.from_public_bytes(epk)
        return ec.EllipticCurvePublicKey.from_encoded_point(priv.curve, epk)
    except ValueError:
        raise IntegrityError("ефемерний публічний ключ пошкоджено") from None


def encrypt_small(pub, data: bytes) -> dict:
    """Шифрування тексту / малого файлу публічним ключем. Повертає JSON-сумісний об'єкт."""
    d = describe(pub)
    if d["family"] == "rsa":
        if len(data) > d["max_plain"]:
            raise ValidationError(f"RSA-OAEP-{d['bits']} шифрує не більше {d['max_plain']} Б; "
                                  f"для {len(data)} Б використайте гібридний режим")
        return {"alg": "RSA-OAEP-SHA256", "kid": kid(pub), "ct": base64.b64encode(pub.encrypt(data, OAEP)).decode()}
    if d["family"] in ("ec", "x25519"):
        e, epk = ephemeral_for(pub)
        k = _ecies_key(_ecdh(e, pub), epk, kid(pub), b"hcrypto/ecies|")
        nonce = secrets.token_bytes(12)
        ct = AESGCM(k).encrypt(nonce, data, epk)
        return {"alg": d["encrypt"], "kid": kid(pub), "epk": base64.b64encode(epk).decode(),
                "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()}
    raise InvalidKeyFormatError(f"ключ {d['alg']} призначений лише для підпису, шифрування неможливе")


def decrypt_small(priv, msg: dict) -> bytes:
    try:
        alg, ct = msg["alg"], base64.b64decode(msg["ct"], validate=True)
    except Exception:
        raise InvalidFormatError("повідомлення має неправильний формат") from None
    if msg.get("kid") != kid(priv):
        raise IntegrityError("повідомлення зашифровано для іншого ключа (kid не збігся)")
    d = describe(priv)
    if alg.startswith("RSA"):
        if d["family"] != "rsa":
            raise InvalidKeyFormatError("потрібен приватний ключ RSA")
        try:
            return priv.decrypt(ct, OAEP)
        except ValueError:
            raise IntegrityError("розшифрування RSA-OAEP не вдалося — дані пошкоджено") from None
    if d["family"] not in ("ec", "x25519"):
        raise InvalidKeyFormatError("потрібен приватний ключ EC/X25519")
    epk = base64.b64decode(msg["epk"])
    k = _ecies_key(_ecdh(priv, load_ephemeral(priv, epk)), epk, kid(priv), b"hcrypto/ecies|")
    try:
        return AESGCM(k).decrypt(base64.b64decode(msg["nonce"]), ct, epk)
    except InvalidTag:
        raise IntegrityError("тег AES-GCM не збігся — повідомлення пошкоджено") from None


# ---------------------------------------------------------------------------
# Цифровий підпис
# ---------------------------------------------------------------------------
def sign(priv, data: bytes) -> dict:
    d = describe(priv)
    if d["sign"] is None:
        raise InvalidKeyFormatError(f"ключ {d['alg']} не підтримує підпис (лише обмін ключами)")
    if d["family"] == "rsa":
        sig = priv.sign(data, PSS, hashes.SHA256())
    elif d["family"] == "ec":
        sig = priv.sign(data, ec.ECDSA(CURVE_HASH[priv.curve.name]()))
    else:
        sig = priv.sign(data)
    return {"alg": d["sign"], "kid": kid(priv), "fingerprint": fingerprint(priv.public_key()),
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "signed_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "sig": base64.b64encode(sig).decode()}


def verify(pub, data: bytes, sigobj: dict) -> tuple[bool, str]:
    """Повертає (валідність, пояснення). Не кидає виняток на недійсний підпис."""
    try:
        sig = base64.b64decode(sigobj["sig"], validate=True)
    except Exception:
        raise InvalidFormatError("файл підпису пошкоджено") from None
    if sigobj.get("kid") != kid(pub):
        return False, "підпис створено іншим ключем (kid не збігся)"
    if sigobj.get("sha256") != hashlib.sha256(data).hexdigest():
        reason = "дані змінено після підписання (SHA-256 не збігся)"
    else:
        reason = "криптографічна перевірка не пройдена"
    d = describe(pub)
    try:
        if d["family"] == "rsa":
            pub.verify(sig, data, PSS, hashes.SHA256())
        elif d["family"] == "ec":
            pub.verify(sig, data, ec.ECDSA(CURVE_HASH[pub.curve.name]()))
        elif d["family"] == "ed25519":
            pub.verify(sig, data)
        else:
            raise InvalidKeyFormatError("X25519 не підтримує підпис")
        return True, f"{sigobj.get('alg')}, ключ {fingerprint(pub)[:24]}…, підписано {sigobj.get('signed_at', '?')}"
    except InvalidSignature:
        return False, reason


def dumps(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)
