"""Гібридне шифрування (завдання 3).

Відправник:
  1) генерує випадковий ключ даних DEK (AES-256, CSPRNG) і nonce 12 Б;
  2) шифрує вміст AES-256-GCM, заголовок пакета — AAD;
  3) для кожного одержувача «обгортає» DEK його публічним ключем:
       RSA      -> RSA-OAEP-SHA256(DEK)
       EC/X25519 -> ECDH-ES з ефемерним ключем + HKDF-SHA256 -> KEK -> AES-KeyWrap(RFC 3394)(DEK);
  4) (необов'язково) підписує пакет своїм приватним ключем (RSA-PSS / ECDSA / Ed25519).
Одержувач приватним ключем відновлює DEK, перевіряє тег GCM і (якщо є) підпис відправника.

Пакет:  MAGIC "HCH1" | u32 довжина заголовка | заголовок JSON | шифртекст+тег | підпис
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from . import asymmetric as A
from .errors import (IntegrityError, InvalidFormatError, InvalidKeyFormatError, NotRecipientError,
                     SignatureError, ValidationError)

MAGIC = b"HCH1"


def _b64(b):
    return base64.b64encode(b).decode()


def _unb64(s):
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise InvalidFormatError("некоректне base64-поле пакета") from None


def _wrap(pub, dek: bytes) -> dict:
    d = A.describe(pub)
    rk = A.kid(pub)
    if d["family"] == "rsa":
        return {"kid": rk, "alg": f"RSA-OAEP-256 ({d['bits']})", "ek": _b64(pub.encrypt(dek, A.OAEP))}
    if d["family"] in ("ec", "x25519"):
        e, epk = A.ephemeral_for(pub)
        kek = A._ecies_key(A._ecdh(e, pub), epk, rk, b"hcrypto/hybrid-kw|")
        return {"kid": rk, "alg": f"ECDH-ES+A256KW ({d['alg']})", "epk": _b64(epk),
                "ek": _b64(aes_key_wrap(kek, dek))}
    raise InvalidKeyFormatError(f"ключ {d['alg']} не підходить для шифрування (лише підпис)")


def _unwrap(priv, r: dict) -> bytes:
    try:
        if r["alg"].startswith("RSA"):
            return priv.decrypt(_unb64(r["ek"]), A.OAEP)
        epk = _unb64(r["epk"])
        kek = A._ecies_key(A._ecdh(priv, A.load_ephemeral(priv, epk)), epk, A.kid(priv), b"hcrypto/hybrid-kw|")
        return aes_key_unwrap(kek, _unb64(r["ek"]))
    except (ValueError, InvalidUnwrap):
        raise IntegrityError("не вдалося відновити симетричний ключ (обгорнутий ключ пошкоджено)") from None


def encrypt(data: bytes, recipients: list, sender_priv=None, filename: str | None = None) -> tuple[bytes, dict]:
    if not recipients:
        raise ValidationError("потрібен хоча б один одержувач")
    dek = secrets.token_bytes(32)               # випадковий симетричний ключ, лише для цього пакета
    nonce = secrets.token_bytes(12)
    header = {
        "v": 1, "enc": "AES-256-GCM", "nonce": _b64(nonce), "size": len(data),
        "ct_len": len(data) + 16, "name": filename,
        "recipients": [_wrap(p, dek) for p in recipients],
        "sender": None,
        "created": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    if sender_priv is not None:
        sd = A.describe(sender_priv)
        if not sd["sign"]:
            raise InvalidKeyFormatError(f"ключ відправника {sd['alg']} не вміє підписувати")
        header["sender"] = {"kid": A.kid(sender_priv), "alg": sd["sign"],
                            "fingerprint": A.fingerprint(sender_priv.public_key())}
    hb = json.dumps(header, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    head = MAGIC + struct.pack(">I", len(hb)) + hb
    ct = AESGCM(dek).encrypt(nonce, data, head)
    blob = head + ct
    if sender_priv is not None:
        blob += base64.b64decode(A.sign(sender_priv, blob)["sig"])   # підпис над заголовком і шифртекстом
    info = {"recipients": [r["alg"] for r in header["recipients"]], "signed": sender_priv is not None,
            "overhead": len(blob) - len(data)}
    return blob, info


def parse(blob: bytes) -> tuple[dict, bytes, bytes, bytes]:
    if len(blob) < 8 or blob[:4] != MAGIC:
        raise InvalidFormatError("дані не є гібридним пакетом (невірний MAGIC)")
    (n,) = struct.unpack(">I", blob[4:8])
    if n > 1 << 20 or 8 + n > len(blob):
        raise InvalidFormatError("пакет обрізано (заголовок)")
    try:
        h = json.loads(blob[8:8 + n])
        ct_len = int(h["ct_len"])
        h["recipients"]
    except Exception:
        raise InvalidFormatError("заголовок пакета пошкоджено") from None
    head = blob[:8 + n]
    ct = blob[8 + n: 8 + n + ct_len]
    sig = blob[8 + n + ct_len:]
    if len(ct) != ct_len:
        raise IntegrityError("пакет обрізано: шифртекст коротший за заявлений")
    if h.get("sender") is None and sig:
        raise IntegrityError("після шифртексту є зайві байти")
    return h, head, ct, sig


def decrypt(blob: bytes, priv, sender_pub=None, require_signature: bool = False) -> tuple[bytes, dict]:
    h, head, ct, sig = parse(blob)
    my = A.kid(priv)
    rec = next((r for r in h["recipients"] if r.get("kid") == my), None)
    if rec is None:
        raise NotRecipientError(f"пакет не адресовано ключу {A.fingerprint(priv.public_key())[:24]}…; "
                                f"одержувачі: {', '.join(r['kid'] for r in h['recipients'])}")
    dek = _unwrap(priv, rec)
    try:
        data = AESGCM(dek).decrypt(_unb64(h["nonce"]), ct, head)
    except InvalidTag:
        raise IntegrityError("тег AES-GCM не збігся — вміст або заголовок пакета змінено") from None
    sig_status = "відсутній"
    if h.get("sender"):
        if sender_pub is None:
            sig_status = "є, але не перевірено (не вказано ключ відправника)"
            if require_signature:
                raise SignatureError("потрібна перевірка підпису, але ключ відправника не задано")
        else:
            ok, why = A.verify(sender_pub, head + ct,
                               {"sig": _b64(sig), "kid": h["sender"]["kid"],
                                "sha256": hashlib.sha256(head + ct).hexdigest(), "alg": h["sender"]["alg"]})
            if not ok:
                raise SignatureError(f"підпис відправника недійсний: {why}")
            sig_status = f"дійсний ({h['sender']['alg']})"
    elif require_signature:
        raise SignatureError("пакет не підписано")
    return data, {"enc": h["enc"], "unwrap": rec["alg"], "signature": sig_status, "name": h.get("name"),
                  "recipients": len(h["recipients"]), "created": h["created"]}
