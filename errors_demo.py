#!/usr/bin/env python3
"""Демонстрація обробки виняткових ситуацій (завдання 4).

Кожен сценарій навмисно створює помилкову ситуацію; програма перехоплює власний
виняток, записує подію FAIL у журнал і продовжує роботу.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import sys
import tempfile

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from hcrypto import asymmetric as A
from hcrypto import hybrid as H
from hcrypto import symmetric as S
from hcrypto.audit import EventLog
from hcrypto.errors import CryptoLabError

TTY = sys.stdout.isatty()
G, R, B, D = ("\033[32m", "\033[31;1m", "\033[1m", "\033[0m") if TTY else ("",) * 4
PW = "Demo-Password-2026"


def main():
    w = tempfile.mkdtemp(prefix="errdemo_")
    log = EventLog()
    p = lambda n: os.path.join(w, n)
    # підготовка: ключі й зашифровані дані
    bob, alice, eve = A.generate("rsa-2048"), A.generate("ed25519"), A.generate("x25519")
    for k, n in ((bob, "bob"), (alice, "alice"), (eve, "eve")):
        A.save_keypair(k, w, n, PW)
    weak = rsa.generate_private_key(65537, 1024)
    open(p("weak_pub.pem"), "wb").write(weak.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    open(p("garbage.pem"), "wb").write(b"-----BEGIN PUBLIC KEY-----\nTm90IGEga2V5IGF0IGFsbA==\n-----END PUBLIC KEY-----\n")
    store = S.SymKeyStore(p("ks.json"))
    sk = store.create("demo", PW, 256, max_uses=2)
    data = "Платіжне доручення №42: 15 000 грн на рахунок UA21...".encode()
    blob, _ = S.encrypt_with_store(store, sk, data, "gcm")
    cbc, _ = S.encrypt_with_store(store, sk, data, "cbc-hmac")
    pkg, _ = H.encrypt(data, [bob.public_key()], alice)
    msg = A.encrypt_small(bob.public_key(), b"short secret")
    sig = A.sign(alice, data)

    def flip(b: bytes, i: int) -> bytes:
        x = bytearray(b)
        x[i] ^= 0x01
        return bytes(x)

    def tamper_ks(field, value):
        db = json.load(open(p("ks.json")))
        db["keys"][sk.key_id][field] = value
        json.dump(db, open(p("ks2.json"), "w"))
        return S.SymKeyStore(p("ks2.json")).unlock(sk.key_id, PW)

    hdr_len = len(H.parse(pkg)[1])
    h, _, _, _ = H.parse(pkg)
    bad_wrap = dict(h)
    bad_wrap["recipients"] = [dict(h["recipients"][0], ek=base64.b64encode(flip(base64.b64decode(h["recipients"][0]["ek"]), 5)).decode())]

    def verify_raise(pub, d, s):
        ok, why = A.verify(pub, d, s)
        if not ok:
            from hcrypto.errors import SignatureError
            raise SignatureError(why)

    scenarios = [
        ("Ключі", "PEM зі сміттям замість ключа", lambda: A.load_public(p("garbage.pem"))),
        ("Ключі", "приватний ключ замість публічного", lambda: A.load_public(p("bob_priv.pem"))),
        ("Ключі", "слабкий ключ RSA-1024", lambda: A.load_public(p("weak_pub.pem"))),
        ("Ключі", "неправильний пароль до PEM", lambda: A.load_private(p("bob_priv.pem"), "wrong-pass-123")),
        ("Ключі", "неправильний пароль до ключа AES", lambda: S.SymKeyStore(p("ks.json")).unlock("demo", "Wrong-Pass-99")),
        ("Ключі", "keystore: змінено uses (лічильник)", lambda: tamper_ks("uses", 0)),
        ("Ключі", "keystore: змінено max_uses", lambda: tamper_ks("max_uses", 10 ** 6)),
        ("AES", "невідомий режим 'ecb'", lambda: S.encrypt_bytes(sk.raw(), sk.key_id, data, "ecb")),
        ("AES", "1 біт шифртексту GCM змінено", lambda: S.decrypt_bytes(sk.raw(), flip(blob, len(blob) - 20))),
        ("AES", "тег GCM змінено", lambda: S.decrypt_bytes(sk.raw(), flip(blob, len(blob) - 1))),
        ("AES", "HMAC CBC змінено", lambda: S.decrypt_bytes(sk.raw(), flip(cbc, len(cbc) - 1))),
        ("AES", "режим у заголовку gcm→ccm", lambda: S.decrypt_bytes(sk.raw(), blob.replace(b'"gcm"', b'"ccm"'))),
        ("AES", "контейнер обрізано", lambda: S.decrypt_bytes(sk.raw(), blob[:30])),
        ("AES", "не контейнер (довільний файл)", lambda: S.decrypt_bytes(sk.raw(), b"hello world")),
        ("AES", "ліміт використань ключа вичерпано", lambda: S.encrypt_with_store(store, sk, data, "gcm")),
        ("RSA/ECC", "текст > 190 Б для RSA-2048-OAEP", lambda: A.encrypt_small(bob.public_key(), b"x" * 300)),
        ("RSA/ECC", "шифрування ключем Ed25519", lambda: A.encrypt_small(alice.public_key(), b"x")),
        ("RSA/ECC", "шифртекст RSA пошкоджено", lambda: A.decrypt_small(bob, dict(msg, ct=base64.b64encode(flip(base64.b64decode(msg["ct"]), 9)).decode()))),
        ("Підпис", "дані змінено після підпису", lambda: verify_raise(alice.public_key(), data + b"0", sig)),
        ("Підпис", "перевірка чужим публічним ключем", lambda: verify_raise(A.generate("ed25519").public_key(), data, sig)),
        ("Гібрид", "розшифрування чужим ключем (Eve)", lambda: H.decrypt(pkg, eve)),
        ("Гібрид", "обгорнутий ключ AES пошкоджено", lambda: H.decrypt(H.MAGIC + __import__("struct").pack(">I", len(json.dumps(bad_wrap, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode())) + json.dumps(bad_wrap, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode() + pkg[hdr_len:], bob)),
        ("Гібрид", "шифртекст пакета змінено", lambda: H.decrypt(flip(pkg, hdr_len + 3), bob)),
        ("Гібрид", "підпис відправника підроблено", lambda: H.decrypt(pkg, bob, A.generate("ed25519").public_key())),
        ("Гібрид", "пакет обрізано", lambda: H.decrypt(pkg[: hdr_len + 10], bob)),
    ]
    print(f"{B}Демонстрація обробки виняткових ситуацій ({len(scenarios)} сценаріїв){D}")
    print(f"  {'№':>2}  {'група':<8}{'ситуація':<38}{'виняток':<24}повідомлення")
    caught = 0
    for i, (grp, title, fn) in enumerate(scenarios, 1):
        try:
            fn()
            print(f"  {i:>2}  {grp:<8}{title:<38}{R}НЕ ВИЯВЛЕНО{D}")
            log.event("error_demo", "OK", scenario=title)
        except CryptoLabError as e:
            caught += 1
            name = type(e).__name__
            print(f"  {i:>2}  {grp:<8}{title:<38}{G}{name:<24}{D}{str(e)[:58]}")
            log.event("error_demo", "FAIL", scenario=title, error=name, detail=str(e)[:120])
    print(f"{B}Перехоплено {caught} з {len(scenarios)}; аварійних завершень: 0. Події записано в журнал (status=FAIL).{D}")
    shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__":
    main()
