"""Журналювання подій (завдання 5).

JSON Lines: один рядок — одна подія {seq, ts, op, status OK|FAIL, alg, key_bits, size, ms, error, ...}.
Записи зчеплені гешем (prev, h), тому видалення чи редагування рядка виявляється (verify_chain).
Поля-секрети (password, key, dek, nonce, iv, salt, plaintext) примусово маскуються.
"""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from datetime import datetime, timezone

from . import config as C

GENESIS = "0" * 64
SENSITIVE = {"password", "key", "dek", "kek", "nonce", "iv", "salt", "plaintext", "secret", "private"}


def _canon(r):
    return json.dumps(r, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


class EventLog:
    def __init__(self, path: str = C.LOG_PATH):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.seq, self.prev = 0, GENESIS
        if os.path.exists(path):
            last = None
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                try:
                    r = json.loads(last)
                    self.seq, self.prev = r["seq"], r["h"]
                except (json.JSONDecodeError, KeyError):
                    pass

    def event(self, op: str, status: str, **fields) -> dict:
        for k in list(fields):
            if k.lower() in SENSITIVE:
                fields[k] = "***"
        self.seq += 1
        rec = {"seq": self.seq, "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
               "op": op, "status": status, **{k: v for k, v in fields.items() if v is not None},
               "prev": self.prev}
        rec["h"] = hashlib.sha256(self.prev.encode() + _canon(rec)).hexdigest()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.prev = rec["h"]
        return rec


def records(path: str = C.LOG_PATH) -> list[dict]:
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    out.append({"_bad": line[:40]})
    return out


def verify_chain(path: str = C.LOG_PATH) -> tuple[bool, str]:
    prev = GENESIS
    rs = records(path)
    for i, r in enumerate(rs, 1):
        if "_bad" in r:
            return False, f"рядок {i} пошкоджено"
        body = {k: v for k, v in r.items() if k != "h"}
        if body.get("prev") != prev or r.get("seq") != i:
            return False, f"розрив ланцюжка на записі seq={r.get('seq')} (видалено/вставлено)"
        if hashlib.sha256(prev.encode() + _canon(body)).hexdigest() != r.get("h"):
            return False, f"запис seq={r.get('seq')} змінено"
        prev = r["h"]
    return True, f"ланцюжок цілий, записів: {len(rs)}"


def summary(path: str = C.LOG_PATH) -> dict:
    rs = [r for r in records(path) if "_bad" not in r]
    ops = Counter((r["op"], r["status"]) for r in rs)
    errs = Counter(r.get("error") for r in rs if r["status"] == "FAIL")
    alerts = []
    ok, msg = verify_chain(path)
    if not ok:
        alerts.append(("CRITICAL", msg))
    n_int = errs.get("IntegrityError", 0)
    if n_int:
        alerts.append(("HIGH", f"порушення цілісності даних: {n_int}"))
    n_sig = errs.get("SignatureError", 0)
    if n_sig:
        alerts.append(("HIGH", f"недійсні підписи / автентифікація: {n_sig}"))
    n_pw = errs.get("BadPasswordError", 0)
    if n_pw >= 3:
        alerts.append(("MEDIUM", f"невдалі паролі: {n_pw} — можливий підбір"))
    for e in ("InvalidKeyFormatError", "NotRecipientError", "KeyPolicyError", "InvalidFormatError"):
        if errs.get(e):
            alerts.append(("LOW", f"{e}: {errs[e]}"))
    return {"total": len(rs), "ops": ops, "errors": errs, "alerts": alerts, "chain": (ok, msg)}
