#!/usr/bin/env python3
"""Вимірювання продуктивності (завдання 4).

  * AES: режими gcm / ccm / cbc-hmac / ctr-hmac × ключі 128/192/256 × обсяги 1 КБ … 10 МБ;
  * RSA 2048/3072/4096, ECC (P-256/P-384/P-521, X25519, Ed25519): генерація ключів,
    шифрування/розшифрування 32 Б (ключ AES), підпис/перевірка 1 КБ, розмір підпису;
  * гібридна схема для різних ключів одержувача та обсягів.
Час — медіана з 7 серій; у кожній серії операція повторюється стільки разів,
щоб серія тривала ≥ 30 мс (для малих операцій це прибирає похибку таймера).
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import secrets
import statistics as st
import sys
import time

import cryptography
from cryptography.hazmat.backends.openssl import backend

from hcrypto import asymmetric as A
from hcrypto import hybrid as H
from hcrypto import symmetric as S

SIZES = {"1 КБ": 1024, "100 КБ": 100 * 1024, "1 МБ": 1 << 20, "10 МБ": 10 << 20}


def timeit(fn, series=7, min_t=0.03, max_loops=20000):
    for _ in range(3):                           # прогрів (кеші, алокації пам'яті)
        fn()
    t0 = time.perf_counter()
    fn()
    one = max(time.perf_counter() - t0, 1e-7)
    loops = max(1, min(max_loops, int(min_t / one)))
    res = []
    for _ in range(series):
        t0 = time.perf_counter()
        for _ in range(loops):
            fn()
        res.append((time.perf_counter() - t0) / loops)
    return st.median(res) * 1000        # мс


def bench_aes(quick=False):
    rows = []
    # глобальний прогрів: перші великі алокації (10 МБ) повільніші через page faults / mmap
    big = secrets.token_bytes(SIZES["10 МБ"])
    for mode in S.MODES:
        for bits in (128, 192, 256):
            k = secrets.token_bytes(bits // 8)
            for _ in range(3):
                S.decrypt_bytes(k, S.encrypt_bytes(k, "w", big, mode))
    del big
    for mode in S.MODES:
        for bits in (128, 192, 256):
            key = secrets.token_bytes(bits // 8)
            for lbl, size in SIZES.items():
                data = secrets.token_bytes(size)
                blob = S.encrypt_bytes(key, "bench", data, mode)
                e = timeit(lambda: S.encrypt_bytes(key, "bench", data, mode), 5 if size > 1 << 20 else 7)
                d = timeit(lambda: S.decrypt_bytes(key, blob), 5 if size > 1 << 20 else 7)
                assert S.decrypt_bytes(key, blob) == data
                rows.append(dict(mode=mode, bits=bits, size=lbl, bytes=size, enc_ms=e, dec_ms=d,
                                 enc_mbps=size / 1048576 / (e / 1000), dec_mbps=size / 1048576 / (d / 1000),
                                 overhead=len(blob) - size))
                print(f"  AES {mode:<9}{bits:>4} {lbl:>7}: enc {e:9.4f} мс  dec {d:9.4f} мс  "
                      f"({rows[-1]['enc_mbps']:7.1f} / {rows[-1]['dec_mbps']:7.1f} МіБ/с)  +{rows[-1]['overhead']} Б", flush=True)
    return rows


def bench_asym():
    rows = []
    msg32, doc = secrets.token_bytes(32), secrets.token_bytes(1024)
    for alg in ("rsa-2048", "rsa-3072", "rsa-4096", "ec-p256", "ec-p384", "ec-p521", "x25519", "ed25519"):
        gens = []
        for _ in range(9 if not alg.startswith("rsa-4") else 5):
            t0 = time.perf_counter()
            priv = A.generate(alg)
            gens.append((time.perf_counter() - t0) * 1000)
        pub = priv.public_key()
        d = A.describe(priv)
        r = dict(alg=d["alg"].replace("EC-secp256r1", "ECC P-256").replace("EC-secp384r1", "ECC P-384")
                 .replace("EC-secp521r1", "ECC P-521"), key=alg, keygen_ms=st.median(gens),
                 keygen_min=min(gens), keygen_max=max(gens),
                 pub_pem=len(A.public_pem(pub)))
        if d["encrypt"]:
            m = A.encrypt_small(pub, msg32)
            r["enc_ms"] = timeit(lambda: A.encrypt_small(pub, msg32))
            r["dec_ms"] = timeit(lambda: A.decrypt_small(priv, m))
            r["ct_bytes"] = len(__import__("base64").b64decode(m["ct"])) + (len(__import__("base64").b64decode(m.get("epk", ""))) if m.get("epk") else 0)
        if d["sign"]:
            s = A.sign(priv, doc)
            r["sign_ms"] = timeit(lambda: A.sign(priv, doc))
            r["verify_ms"] = timeit(lambda: A.verify(pub, doc, s))
            r["sig_bytes"] = len(__import__("base64").b64decode(s["sig"]))
        rows.append(r)
        print("  " + "  ".join(f"{k}={v:.3f}" if isinstance(v, float) else f"{k}={v}" for k, v in r.items()), flush=True)
    return rows


def bench_hybrid():
    rows = []
    for alg in ("rsa-2048", "rsa-3072", "rsa-4096", "x25519", "ec-p256"):
        priv = A.generate(alg)
        pub = priv.public_key()
        for lbl in ("1 КБ", "1 МБ", "10 МБ"):
            data = secrets.token_bytes(SIZES[lbl])
            blob, meta = H.encrypt(data, [pub])
            e = timeit(lambda: H.encrypt(data, [pub]), 5)
            d = timeit(lambda: H.decrypt(blob, priv), 5)
            assert H.decrypt(blob, priv)[0] == data
            rows.append(dict(key=alg, alg=A.describe(pub)["alg"], size=lbl, enc_ms=e, dec_ms=d, overhead=meta["overhead"]))
            print(f"  hybrid {alg:<9}{lbl:>7}: enc {e:8.3f} мс  dec {d:8.3f} мс  +{meta['overhead']} Б", flush=True)
    return rows


def env():
    cpu = platform.processor() or "?"
    try:
        with open("/proc/cpuinfo") as f:
            cpu = next(l.split(":", 1)[1].strip() for l in f if l.startswith("model name"))
    except (OSError, StopIteration):
        pass
    return dict(python=platform.python_version(), cryptography=cryptography.__version__,
                openssl=backend.openssl_version_text(), os=f"{platform.system()} {platform.release()}", cpu=cpu,
                cores=os.cpu_count())


def charts(aes, asym, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    pal = ["#257de0", "#f47230", "#00b894", "#f2a600"]
    names = {"gcm": "GCM", "ccm": "CCM", "cbc-hmac": "CBC+HMAC", "ctr-hmac": "CTR+HMAC"}

    def style(ax):
        ax.grid(axis="y", color="#e6e6e6", linewidth=0.8)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for s in ("left", "bottom"):
            ax.spines[s].set_color("#999999")
        ax.tick_params(colors="#666666")

    # 1) AES 10 МБ: пропускна здатність шифрування за режимом і ключем
    fig, ax = plt.subplots(figsize=(9, 3.6))
    modes = list(names)
    bw = 0.26
    for i, bits in enumerate((128, 192, 256)):
        vals = [next(r["enc_mbps"] for r in aes if r["mode"] == m and r["bits"] == bits and r["size"] == "10 МБ") for m in modes]
        xs = [j + (i - 1) * bw for j in range(len(modes))]
        b = ax.bar(xs, vals, width=bw - 0.03, color=pal[i], label=f"AES-{bits}", edgecolor="white")
        ax.bar_label(b, labels=[f"{v:.0f}" for v in vals], fontsize=8, color="#191919", padding=2)
    ax.set_xticks(range(len(modes)), [names[m] for m in modes])
    ax.set_ylabel("МіБ/с (10 МБ, шифрування)", color="#666666")
    ax.legend(frameon=False, ncols=3, loc="upper right")
    style(ax)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "bench_aes.png"), dpi=200)
    plt.close(fig)

    # 2) асиметричні операції (мс, логарифмічна шкала)
    ops = [("keygen_ms", "генерація ключа"), ("dec_ms", "розшифрування 32 Б"), ("sign_ms", "підпис 1 КБ"), ("verify_ms", "перевірка")]
    fig, ax = plt.subplots(figsize=(9, 3.8))
    algs = [r["alg"] for r in asym]
    bw = 0.2
    for i, (k, lbl) in enumerate(ops):
        xs, vals = [], []
        for j, r in enumerate(asym):
            if k in r:
                xs.append(j + (i - 1.5) * bw)
                vals.append(r[k])
        ax.bar(xs, vals, width=bw - 0.02, color=pal[i], label=lbl, edgecolor="white")
    ax.set_yscale("log")
    ax.set_xticks(range(len(algs)), algs, fontsize=9)
    ax.set_ylabel("мс (логарифмічна шкала)", color="#666666")
    ax.legend(frameon=False, ncols=4, loc="upper center", bbox_to_anchor=(0.5, 1.13), fontsize=9)
    style(ax)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "bench_asym.png"), dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="outputs")
    ap.add_argument("--only", choices=["aes", "asym", "hybrid"])
    a = ap.parse_args()
    e = env()
    print(f"Python {e['python']}, cryptography {e['cryptography']}, {e['openssl']}; {e['cpu']}, {e['cores']} ядра; {e['os']}")
    res = {"env": e}
    if a.only in (None, "aes"):
        print("[1/3] AES: 4 режими × 3 ключі × 4 обсяги")
        res["aes"] = bench_aes()
    if a.only in (None, "asym"):
        print("[2/3] RSA / ECC")
        res["asym"] = bench_asym()
    if a.only in (None, "hybrid"):
        print("[3/3] Гібридна схема")
        res["hybrid"] = bench_hybrid()
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "bench.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    for key in ("aes", "asym", "hybrid"):
        if key in res:
            with open(os.path.join(a.out, f"bench_{key}.csv"), "w", newline="", encoding="utf-8") as f:
                cols = sorted({k for r in res[key] for k in r}, key=lambda k: list(res[key][0]).index(k) if k in res[key][0] else 99)
                w = csv.DictWriter(f, fieldnames=cols)
                w.writeheader()
                w.writerows(res[key])
    if "aes" in res and "asym" in res:
        charts(res["aes"], res["asym"], a.out)
    print(f"Результати -> {a.out}/bench.json, bench_*.csv, bench_aes.png, bench_asym.png")


if __name__ == "__main__":
    sys.exit(main())
