#!/usr/bin/env python3
"""hcrypto — консольний прототип (завдання 5).

    python app.py                 інтерактивне меню
    python app.py <команда> ...   окремі команди (див. python app.py -h)

Користувач обирає режим (лише симетричне AES або гібридне RSA/ECC + AES), вводить текст
чи вказує файл; після кожної операції виводяться алгоритм, розмір ключа, обсяг даних і час.
Усі спроби шифрування, розшифрування, підпису та перевірки фіксуються в logs/events.jsonl.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import sys
import time

from hcrypto import asymmetric as A
from hcrypto import config as C
from hcrypto import hybrid as H
from hcrypto import symmetric as S
from hcrypto.audit import EventLog, records, summary, verify_chain
from hcrypto.errors import CryptoLabError, ValidationError

TTY = sys.stdout.isatty()
c = (lambda code: (lambda s: f"\033[{code}m{s}\033[0m")) if TTY else (lambda code: (lambda s: str(s)))
GREEN, RED, YEL, BOLD, CYAN, DIM = c("32"), c("31;1"), c("33"), c("1"), c("36"), c("2")
LOG = EventLog()
ARMOR = "-----BEGIN HCRYPTO MESSAGE-----"


def ok(m):
    print(GREEN("  ✔ ") + m)


def fail(m):
    print(RED("  ✘ ") + m)


def info(label, value):
    print(f"    {DIM(f'{label:<16}')}{value}")


def ask(prompt, default=None):
    v = input(f"  {prompt}{f' [{default}]' if default else ''}: ").strip()
    return v or (default or "")


def ask_pw(prompt="Пароль", confirm=False):
    env = os.environ.get("HC_PASSWORD")          # лише для автотестів
    if env:
        return env
    pw = getpass.getpass(f"  {prompt}: ")
    if confirm and getpass.getpass("  Повторіть пароль: ") != pw:
        raise ValidationError("паролі не збігаються")
    return pw


def ms(t0):
    return (time.perf_counter() - t0) * 1000


def human(n):
    return f"{n} Б" if n < 1024 else (f"{n / 1024:.1f} КіБ" if n < 1 << 20 else f"{n / 1048576:.2f} МіБ")


# ----------------------------------------------------------------- введення --
def read_input(src: str | None = None) -> tuple[bytes, str]:
    """Повертає (дані, опис джерела). src: 'text:...' або шлях до файлу; None — запитати."""
    if src is None:
        kind = ask("Джерело даних: [t] ввести текст, [f] файл", "t").lower()
        if kind.startswith("t"):
            txt = input("  Текст: ")
            if not txt:
                raise ValidationError("порожній текст")
            return txt.encode("utf-8"), "текст"
        src = ask("Шлях до файлу")
    if src.startswith("text:"):
        return src[5:].encode(), "текст"
    if not os.path.isfile(src):
        raise ValidationError(f"файл не знайдено: {src}")
    if os.path.getsize(src) > C.MAX_INPUT_BYTES:
        raise ValidationError("файл завеликий (> 512 МіБ)")
    with open(src, "rb") as f:
        return f.read(), src


def read_blob(src: str | None = None) -> bytes:
    """Шифртекст: шлях до файлу або вставлений ASCII-armor/base64."""
    if src is None:
        src = ask("Файл з шифртекстом або вставте рядок base64")
    s = src.strip()
    if os.path.isfile(s):
        with open(s, "rb") as f:
            data = f.read()
        if data.startswith(ARMOR.encode()):
            return dearmor(data.decode())
        return data
    try:
        return dearmor(s) if s.startswith(ARMOR) else base64.b64decode(s, validate=True)
    except Exception:
        raise ValidationError("це не файл і не коректний base64") from None


def armor(b: bytes) -> str:
    t = base64.b64encode(b).decode()
    return ARMOR + "\n" + "\n".join(t[i:i + 76] for i in range(0, len(t), 76)) + "\n-----END HCRYPTO MESSAGE-----\n"


def dearmor(s: str) -> bytes:
    body = "".join(l for l in s.strip().splitlines() if not l.startswith("-----"))
    return base64.b64decode(body, validate=True)


def write_output(data: bytes, default: str | None, out: str | None, text_mode: bool):
    if out is None and (default is not None or text_mode):
        out = ask("Зберегти у файл (Enter — " + ("лише показати" if text_mode else default) + ")",
                  None if text_mode else default)
    if out:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "wb") as f:
            f.write(data)
        info("Записано", f"{out} ({human(len(data))})")
    return out


def run(op: str, fn, **logfields):
    """Виконує операцію, логує OK/FAIL, перетворює винятки на повідомлення."""
    try:
        res = fn()
        return res
    except CryptoLabError as e:
        LOG.event(op, "FAIL", error=type(e).__name__, detail=str(e)[:160], **logfields)
        fail(f"{type(e).__name__}: {e}")
    except (OSError, UnicodeError) as e:
        LOG.event(op, "FAIL", error=type(e).__name__, detail=str(e)[:160], **logfields)
        fail(f"{type(e).__name__}: {e}")


# ============================================================ симетричне ==
def sym_new(label=None, bits=None, max_uses=None):
    store = S.SymKeyStore()
    label = label or ask("Мітка ключа", "main")
    bits = int(bits or ask("Розмір ключа AES (128/192/256)", "256"))
    max_uses = int(max_uses or C.KEY_MAX_USES)
    pw = ask_pw("Пароль для захисту ключа (≥10 символів)", confirm=True)
    t0 = time.perf_counter()
    sk = store.create(label, pw, bits, max_uses)
    dt = ms(t0)
    LOG.event("sym_keygen", "OK", alg=f"AES-{bits}", key_bits=bits, key_id=sk.key_id, ms=round(dt, 1))
    ok(f"ключ AES-{bits} створено: key_id={BOLD(sk.key_id)}")
    info("Генератор", "secrets.token_bytes (CSPRNG ОС)")
    info("Зберігання", f"обгорнуто AES-256-GCM, KEK = scrypt(N=2^16, r=8, p=1, salt 16 Б)")
    info("Політика", f"ротація після {max_uses} шифрувань або {C.KEY_MAX_AGE_DAYS} днів")
    info("Час", f"{dt:.0f} мс (переважно scrypt)")
    sk.wipe()


def sym_list():
    store = S.SymKeyStore()
    print(BOLD(f"    {'key_id':<14}{'мітка':<10}{'біт':>4}  {'статус':<12}{'uses':>7}  {'діє до':<11}ротація"))
    for k in store.keys():
        st = store.status(k)
        col = GREEN if st == "active" else (YEL if st in ("rotate-soon", "retired") else RED)
        rot = (f"← {k['rotated_from']}" if k.get("rotated_from") else "") + (f"→ {k['replaced_by']}" if k.get("replaced_by") else "")
        print(f"    {k['key_id']:<14}{k['label'][:9]:<10}{k['bits']:>4}  {col(f'{st:<12}')}{k['uses']:>3}/{k['max_uses']:<3}  "
              f"{k['expires_at'][:10]:<11}{rot}")


def _unlock(store, ref=None):
    ref = ref or ask("Ключ (мітка або key_id)", "main")
    return store.unlock(ref, ask_pw(f"Пароль до ключа «{ref}»"))


def sym_encrypt(ref=None, mode=None, src=None, out=None):
    store = S.SymKeyStore()
    mode = (mode or ask("Режим AES: gcm / ccm / cbc-hmac / ctr-hmac", "gcm")).lower()
    S.get_mode(mode)
    data, what = read_input(src)
    sk = _unlock(store, ref)
    try:
        t0 = time.perf_counter()
        blob, st = S.encrypt_with_store(store, sk, data, mode)
        dt = ms(t0)
    finally:
        sk.wipe()
    m = S.get_mode(mode)
    LOG.event("sym_encrypt", "OK", alg=f"AES-{sk.bits}-{mode.upper()}", key_bits=sk.bits, key_id=sk.key_id,
              size=len(data), out_size=len(blob), ms=round(dt, 3), src=os.path.basename(what))
    ok(f"зашифровано: {m.title}")
    info("Алгоритм", f"AES-{sk.bits}-{mode.upper()}; nonce/IV {m.nonce_len} Б (CSPRNG), тег {m.overhead_tag} Б")
    info("Ключ", f"{sk.key_id}, {sk.bits} біт, використано {sk.record['uses']}/{sk.record['max_uses']}"
         + (YEL("  — скоро ротація!") if st == "rotate-soon" else ""))
    info("Дані", f"{human(len(data))} → {human(len(blob))} (+{len(blob) - len(data)} Б)")
    info("Час", f"{dt:.3f} мс (без розблокування ключа)")
    if what == "текст" and out is None:
        print(armor(blob))
    write_output(blob, None if what == "текст" else what + ".hcs", out, what == "текст")


def sym_decrypt(ref=None, src=None, out=None):
    store = S.SymKeyStore()
    src = src or ask("Файл з шифртекстом або вставте рядок base64")
    blob = read_blob(src)
    h, _, _ = S.parse_container(blob)
    info("Контейнер", f"{h['alg']}-{h['mode'].upper()}, key_id={h['key_id']}")
    sk = _unlock(store, ref or h["key_id"])
    try:
        t0 = time.perf_counter()
        data = S.decrypt_with_store(store, sk, blob)
        dt = ms(t0)
    finally:
        sk.wipe()
    LOG.event("sym_decrypt", "OK", alg=f"{h['alg']}-{h['mode'].upper()}", key_bits=h["key_bits"],
              key_id=h["key_id"], size=len(data), ms=round(dt, 3))
    ok(f"розшифровано та перевірено цілісність ({h['mode']})")
    info("Дані", f"{human(len(blob))} → {human(len(data))}, {dt:.3f} мс")
    base = os.path.basename(src[:-4] if src and src.endswith(".hcs") else "decrypted.bin") if src and os.path.isfile(src) else "decrypted.bin"
    _show_plain(data, out, os.path.join("outputs", base))


def _show_plain(data, out, default="outputs/decrypted.bin"):
    try:
        txt = data.decode("utf-8")
        printable = all(ch.isprintable() or ch in "\n\r\t" for ch in txt)
    except UnicodeDecodeError:
        printable = False
    if out:
        write_output(data, None, out, False)
    elif printable and len(txt) <= 300:
        info("Відкритий текст", CYAN(txt))
    else:
        if printable:
            info("Початок тексту", CYAN(txt.splitlines()[0][:80]) + DIM(" …"))
        write_output(data, default, None, False)


def sym_rotate(ref=None):
    store = S.SymKeyStore()
    sk = _unlock(store, ref)
    pw = ask_pw("Пароль для НОВОГО ключа", confirm=True)
    new = store.rotate(sk, pw)
    LOG.event("sym_rotate", "OK", key_id=sk.key_id, new_key_id=new.key_id, key_bits=new.bits)
    ok(f"ротація: {sk.key_id} → retired (лише розшифрування); новий активний ключ {BOLD(new.key_id)}")
    sk.wipe()
    new.wipe()
    sym_list()


# =========================================================== асиметричне ==
def keygen(alg=None, name=None, directory=None):
    alg = (alg or ask("Алгоритм: rsa-2048/3072/4096, ec-p256/p384/p521, x25519, ed25519", "rsa-3072")).lower()
    name = name or ask("Ім'я власника (префікс файлів)", "user")
    directory = directory or ask("Каталог для ключів", C.KEYS_DIR)
    pw = ask_pw("Пароль для приватного ключа", confirm=True)
    t0 = time.perf_counter()
    priv = A.generate(alg)
    gen = ms(t0)
    res = A.save_keypair(priv, directory, name, pw)
    LOG.event("keygen", "OK", alg=res["alg"], key_bits=res["bits"], kid=A.kid(priv), ms=round(gen, 1))
    ok(f"пару ключів {res['alg']} згенеровано за {gen:.1f} мс")
    info("Приватний", f"{res['private']}  (PKCS#8, PBES2: PBKDF2-SHA256 600 000 + AES-256-CBC)")
    info("Публічний", f"{res['public']}  (PEM SubjectPublicKeyInfo" + (", + .ssh)" if res["family"] != "x25519" else ")"))
    info("Відбиток", res["fingerprint"])
    info("Можливості", f"шифрування: {res['encrypt'] or '—'}; підпис: {res['sign'] or '—'}")


def keyinfo(path=None):
    path = path or ask("Файл ключа (.pem)")
    with open(path, "rb") as f:
        head = f.read(64)
    if b"PRIVATE" in head:
        k = A.load_private(path, ask_pw("Пароль до приватного ключа"))
        kind = "приватний"
    else:
        k = A.load_public(path)
        kind = "публічний"
    d = A.describe(k)
    ok(f"{kind} ключ {d['alg']} коректний")
    info("Розмір", f"{d['bits']} біт")
    info("Відбиток", A.fingerprint(k))
    info("kid", A.kid(k))
    info("Шифрування", d["encrypt"] or "— (лише підпис)")
    info("Підпис", d["sign"] or "— (лише обмін ключами)")
    if d["max_plain"]:
        info("Макс. текст", f"{d['max_plain']} Б для RSA-OAEP")


def asym_encrypt(pub=None, src=None, out=None):
    pubk = A.load_public(pub or ask("Публічний ключ одержувача", "keys/user_pub.pem"))
    data, what = read_input(src)
    t0 = time.perf_counter()
    msg = A.encrypt_small(pubk, data)
    dt = ms(t0)
    d = A.describe(pubk)
    LOG.event("asym_encrypt", "OK", alg=msg["alg"], key_bits=d["bits"], kid=msg["kid"], size=len(data), ms=round(dt, 3))
    ok(f"зашифровано {msg['alg']}")
    info("Ключ", f"{d['alg']}, {A.fingerprint(pubk)[:30]}…")
    info("Дані", f"{len(data)} Б → шифртекст {len(base64.b64decode(msg['ct']))} Б, {dt:.3f} мс")
    blob = (A.dumps(msg) + "\n").encode()
    if out is None:
        print(DIM(A.dumps(msg)))
    write_output(blob, "outputs/message.json", out, True)


def asym_decrypt(priv=None, src=None):
    privk = A.load_private(priv or ask("Приватний ключ", "keys/user_priv.pem"), ask_pw("Пароль до приватного ключа"))
    path = src or ask("Файл з повідомленням (.json)", "outputs/message.json")
    try:
        with open(path, encoding="utf-8") as f:
            msg = json.load(f)
    except (OSError, json.JSONDecodeError):
        raise ValidationError("повідомлення не знайдено або це не JSON") from None
    t0 = time.perf_counter()
    data = A.decrypt_small(privk, msg)
    dt = ms(t0)
    d = A.describe(privk)
    LOG.event("asym_decrypt", "OK", alg=msg["alg"], key_bits=d["bits"], kid=msg.get("kid"), size=len(data), ms=round(dt, 3))
    ok(f"розшифровано {msg['alg']} ({d['alg']}) за {dt:.3f} мс")
    _show_plain(data, None)


def do_sign(priv=None, src=None, out=None):
    privk = A.load_private(priv or ask("Приватний ключ для підпису", "keys/user_priv.pem"), ask_pw("Пароль до приватного ключа"))
    data, what = read_input(src)
    t0 = time.perf_counter()
    sig = A.sign(privk, data)
    dt = ms(t0)
    d = A.describe(privk)
    LOG.event("sign", "OK", alg=sig["alg"], key_bits=d["bits"], kid=sig["kid"], size=len(data), ms=round(dt, 3))
    ok(f"підписано {sig['alg']} за {dt:.3f} мс; підпис {len(base64.b64decode(sig['sig']))} Б")
    info("SHA-256 даних", sig["sha256"][:32] + "…")
    out = out or ask("Файл підпису", (what + ".sig") if what != "текст" else "outputs/text.sig")
    with open(out, "w", encoding="utf-8") as f:
        f.write(A.dumps(sig) + "\n")
    info("Записано", out)


def do_verify(pub=None, src=None, sigpath=None):
    pubk = A.load_public(pub or ask("Публічний ключ підписанта", "keys/user_pub.pem"))
    data, what = read_input(src)
    sigpath = sigpath or ask("Файл підпису", (what + ".sig") if what != "текст" else "outputs/text.sig")
    try:
        with open(sigpath, encoding="utf-8") as f:
            sig = json.load(f)
    except (OSError, json.JSONDecodeError):
        raise ValidationError("файл підпису не знайдено або пошкоджено") from None
    t0 = time.perf_counter()
    valid, why = A.verify(pubk, data, sig)
    dt = ms(t0)
    d = A.describe(pubk)
    LOG.event("verify", "OK" if valid else "FAIL", alg=sig.get("alg"), key_bits=d["bits"], size=len(data),
              ms=round(dt, 3), error=None if valid else "SignatureError", detail=None if valid else why)
    (ok if valid else fail)(("ПІДПИС ДІЙСНИЙ: " if valid else "ПІДПИС НЕДІЙСНИЙ: ") + why + f" [{dt:.3f} мс]")


# ============================================================== гібридне ==
def hybrid_encrypt(pubs=None, src=None, out=None, sender=None):
    pubs = pubs or [p.strip() for p in ask("Публічні ключі одержувачів (через кому)", "keys/user_pub.pem").split(",")]
    keys = [A.load_public(p) for p in pubs]
    data, what = read_input(src)
    sender_priv = None
    if sender is None and ask("Підписати пакет своїм ключем? (y/N)", "n").lower().startswith("y"):
        sender = ask("Ваш приватний ключ", "keys/user_priv.pem")
    if sender:
        sender_priv = A.load_private(sender, ask_pw("Пароль до вашого приватного ключа"))
    t0 = time.perf_counter()
    blob, meta = H.encrypt(data, keys, sender_priv, os.path.basename(what) if what != "текст" else None)
    dt = ms(t0)
    LOG.event("hybrid_encrypt", "OK", alg="AES-256-GCM+" + "/".join(meta["recipients"]), key_bits=256,
              recipients=len(keys), signed=meta["signed"], size=len(data), out_size=len(blob), ms=round(dt, 3))
    ok("гібридне шифрування виконано")
    info("Дані", f"AES-256-GCM, випадковий ключ 256 біт (CSPRNG), nonce 12 Б")
    for p, a in zip(pubs, meta["recipients"]):
        info("Одержувач", f"{os.path.basename(p)}: ключ AES обгорнуто {a}")
    info("Підпис", "так, " + A.describe(sender_priv)["sign"] if sender_priv else "ні")
    info("Розмір", f"{human(len(data))} → {human(len(blob))} (накладні {meta['overhead']} Б)")
    info("Час", f"{dt:.3f} мс")
    if what == "текст" and out is None:
        print(armor(blob))
    write_output(blob, None if what == "текст" else what + ".hch", out, what == "текст")


def hybrid_decrypt(priv=None, src=None, out=None, sender_pub=None):
    blob = read_blob(src)
    privk = A.load_private(priv or ask("Ваш приватний ключ", "keys/user_priv.pem"), ask_pw("Пароль до приватного ключа"))
    h, *_ = H.parse(blob)
    spub = None
    if h.get("sender"):
        info("Відправник", f"підписано {h['sender']['alg']}, {h['sender']['fingerprint'][:28]}…")
        sp = sender_pub if sender_pub is not None else ask("Публічний ключ відправника для перевірки (Enter — пропустити)")
        spub = A.load_public(sp) if sp else None
    t0 = time.perf_counter()
    data, meta = H.decrypt(blob, privk, spub)
    dt = ms(t0)
    d = A.describe(privk)
    LOG.event("hybrid_decrypt", "OK", alg=f"{meta['enc']}+{meta['unwrap']}", key_bits=d["bits"], size=len(data),
              signature=meta["signature"], ms=round(dt, 3))
    ok("пакет розшифровано, тег GCM перевірено")
    info("Ключ AES", f"відновлено приватним ключем {d['alg']} ({meta['unwrap']})")
    info("Підпис", meta["signature"])
    info("Розмір", f"{human(len(blob))} → {human(len(data))}, {dt:.3f} мс")
    _show_plain(data, out, os.path.join("outputs", "received_" + (meta["name"] or "message.bin")))


# ================================================================ журнал ==
def show_log(n=12):
    for r in records()[-n:]:
        st = GREEN("OK  ") if r.get("status") == "OK" else RED("FAIL")
        extra = " ".join(f"{k}={v}" for k, v in r.items()
                         if k not in ("seq", "ts", "op", "status", "prev", "h", "detail"))
        print(f"  {r['seq']:>4} {r['ts'][11:23]} {st} {r['op']:<15} {extra}"[:175])
    s = summary()
    okc, msg = s["chain"]
    print(f"  Записів: {s['total']}; " + ", ".join(f"{op}/{st}={n}" for (op, st), n in sorted(s["ops"].items())))
    print("  Цілісність журналу: " + (GREEN(msg) if okc else RED(msg)))
    for sev, m in s["alerts"]:
        print(f"   {(RED if sev in ('CRITICAL', 'HIGH') else YEL)(f'{sev:<8}')} {m}")


# ================================================================== меню ==
MENU = [
    ("AES", [("1", "Створити ключ", "Створити ключ AES", sym_new), ("2", "Зашифрувати", "Зашифрувати (AES)", sym_encrypt),
             ("3", "Розшифрувати", "Розшифрувати (AES)", sym_decrypt), ("4", "Ротація", "Ротація ключа AES", sym_rotate),
             ("5", "Ключі", "Список ключів AES", sym_list)]),
    ("RSA/ECC", [("6", "Пара ключів", "Згенерувати пару ключів", keygen),
                 ("7", "Шифрувати", "Зашифрувати текст публічним ключем", asym_encrypt),
                 ("8", "Розшифрувати", "Розшифрувати приватним ключем", asym_decrypt), ("9", "Підписати", "Підписати", do_sign),
                 ("10", "Перевірити", "Перевірити підпис", do_verify), ("11", "Інфо", "Інформація про ключ", keyinfo)]),
    ("Гібрид", [("12", "Зашифрувати для одержувача", "Гібридне шифрування (AES-256-GCM + RSA/ECC)", hybrid_encrypt),
                ("13", "Розшифрувати пакет", "Гібридне розшифрування", hybrid_decrypt)]),
    ("Інше", [("14", "Журнал", "Журнал подій", show_log), ("0", "Вихід", "Вихід", None)]),
]
OPNAMES = {"2": "sym_encrypt", "3": "sym_decrypt", "7": "asym_encrypt", "8": "asym_decrypt", "9": "sign",
           "10": "verify", "12": "hybrid_encrypt", "13": "hybrid_decrypt", "1": "sym_keygen", "6": "keygen",
           "4": "sym_rotate", "11": "keyinfo"}


def print_menu():
    for title, items in MENU:
        print(f" {BOLD(f'{title:<8}')}" + "  ".join(f"{CYAN(k.rjust(2))} {short}" for k, short, _, _ in items))


def menu():
    print(BOLD("hcrypto 1.0 — симетричне (AES), асиметричне (RSA/ECC) та гібридне шифрування"))
    print_menu()
    actions = {k: (t, f) for _, items in MENU for k, _, t, f in items}
    while True:
        try:
            choice = input(BOLD("\nОберіть пункт (m — меню): ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not choice:
            continue
        if choice == "0":
            print("До побачення.")
            break
        if choice in ("m", "h", "?"):
            print_menu()
            continue
        if choice not in actions:
            fail(f"немає пункту «{choice}» (m — показати меню)")
            continue
        title, fn = actions[choice]
        print(BOLD(f"── {title} ──"))
        try:
            run(OPNAMES.get(choice, "menu"), fn)
        except (KeyboardInterrupt, EOFError):
            print()
            fail("скасовано")
        except ValueError as e:
            fail(f"некоректне значення: {e}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="app.py", description="hcrypto: AES, RSA/ECC, гібридне шифрування")
    sp = ap.add_subparsers(dest="cmd")
    p = sp.add_parser("sym-new"); p.add_argument("--label"); p.add_argument("--bits", type=int); p.add_argument("--max-uses", type=int)
    sp.add_parser("sym-list")
    p = sp.add_parser("sym-enc"); p.add_argument("--key"); p.add_argument("--mode", default="gcm"); p.add_argument("--in", dest="src", required=True); p.add_argument("-o", "--out")
    p = sp.add_parser("sym-dec"); p.add_argument("--key"); p.add_argument("--in", dest="src", required=True); p.add_argument("-o", "--out")
    p = sp.add_parser("sym-rotate"); p.add_argument("--key")
    p = sp.add_parser("keygen"); p.add_argument("--alg", required=True); p.add_argument("--name", required=True); p.add_argument("--dir", default=C.KEYS_DIR)
    p = sp.add_parser("keyinfo"); p.add_argument("path")
    p = sp.add_parser("encrypt"); p.add_argument("--pub", required=True); p.add_argument("--in", dest="src", required=True); p.add_argument("-o", "--out", required=True)
    p = sp.add_parser("decrypt"); p.add_argument("--priv", required=True); p.add_argument("--in", dest="src", required=True)
    p = sp.add_parser("sign"); p.add_argument("--priv", required=True); p.add_argument("--in", dest="src", required=True); p.add_argument("-o", "--out")
    p = sp.add_parser("verify"); p.add_argument("--pub", required=True); p.add_argument("--in", dest="src", required=True); p.add_argument("--sig", required=True)
    p = sp.add_parser("hybrid-enc"); p.add_argument("--to", nargs="+", required=True); p.add_argument("--in", dest="src", required=True)
    p.add_argument("-o", "--out", required=True); p.add_argument("--sign-with", default="")
    p = sp.add_parser("hybrid-dec"); p.add_argument("--priv", required=True); p.add_argument("--in", dest="src", required=True)
    p.add_argument("-o", "--out"); p.add_argument("--from", dest="sender", default="")
    p = sp.add_parser("log"); p.add_argument("-n", type=int, default=12)
    sp.add_parser("log-verify")
    a = ap.parse_args(argv)
    calls = {
        None: menu,
        "sym-new": lambda: sym_new(a.label, a.bits, a.max_uses), "sym-list": sym_list,
        "sym-enc": lambda: sym_encrypt(a.key, a.mode, a.src, a.out), "sym-dec": lambda: sym_decrypt(a.key, a.src, a.out),
        "sym-rotate": lambda: sym_rotate(a.key),
        "keygen": lambda: keygen(a.alg, a.name, a.dir), "keyinfo": lambda: keyinfo(a.path),
        "encrypt": lambda: asym_encrypt(a.pub, a.src, a.out), "decrypt": lambda: asym_decrypt(a.priv, a.src),
        "sign": lambda: do_sign(a.priv, a.src, a.out), "verify": lambda: do_verify(a.pub, a.src, a.sig),
        "hybrid-enc": lambda: hybrid_encrypt(a.to, a.src, a.out, a.sign_with),
        "hybrid-dec": lambda: hybrid_decrypt(a.priv, a.src, a.out, a.sender),
        "log": lambda: show_log(a.n),
        "log-verify": lambda: (ok if verify_chain()[0] else fail)(verify_chain()[1]),
    }
    opmap = {"sym-enc": "sym_encrypt", "sym-dec": "sym_decrypt", "encrypt": "asym_encrypt", "decrypt": "asym_decrypt",
             "sign": "sign", "verify": "verify", "hybrid-enc": "hybrid_encrypt", "hybrid-dec": "hybrid_decrypt",
             "keygen": "keygen", "sym-new": "sym_keygen", "sym-rotate": "sym_rotate", "keyinfo": "keyinfo"}
    if a.cmd is None:
        menu()
        return 0
    res = run(opmap.get(a.cmd, a.cmd), calls[a.cmd])
    return 0


if __name__ == "__main__":
    sys.exit(main())
