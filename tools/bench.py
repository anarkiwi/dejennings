"""Cold recursive-descent timing and listing fingerprints over a seeded HVSC sample.

``bench.py [--hvsc ROOT] [-n N] [--seed S] [-j J] --out FILE`` writes a JSON line per tune
(seconds, instructions, proven sides, those that drop code, SHA-256 of text without
unreachable-side notes and of source); ``bench.py --compare A B``
prints both runs' quantiles and the tunes whose listings differ. Needs jennings-handler."""

import os

os.environ.setdefault("OMP_NUM_THREADS", "2")
os.environ.setdefault("MKL_NUM_THREADS", "2")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "2")

# pylint: disable=wrong-import-position
import argparse
import dataclasses
import hashlib
import json
import multiprocessing
import random
import time
from pathlib import Path

import numpy as np
from tqdm import tqdm

import dejennings


def one(path):
    """The record of one tune, descended in a fresh process."""
    import jennings_handler  # pylint: disable=import-outside-toplevel,import-error

    rec = {"path": str(path)}
    try:
        img = jennings_handler.load(path)
    except dejennings.LoadError as e:
        rec["load"] = str(e)
        return rec
    t = time.perf_counter()
    lst = dejennings.descend(img)
    rec["s"] = round(time.perf_counter() - t, 3)
    rec["insns"] = len(lst.insns)
    rec["proven"] = len(lst.unreachable)
    rec["dropped"] = sorted(s for s in lst.unreachable if s[1] not in lst.insns)
    text = fingerprint_text(lst)
    rec["text"] = hashlib.sha256(text.encode()).hexdigest()
    rec["source"] = hashlib.sha256(dejennings.source(lst, notes=False).encode()).hexdigest()
    return rec


def fingerprint_text(lst):
    """``lst`` as text without its unreachable-side notes."""
    return dejennings.text(dataclasses.replace(lst, unreachable={}))


def sample(root, n, seed):
    """``n`` ``.sid`` paths under ``root``, drawn as jennings-handler's ``hvsc_sample.py``."""
    paths = sorted(Path(root).rglob("*.sid"))
    return sorted(random.Random(seed).sample(paths, min(n, len(paths))))


def quantiles(recs):
    """``{median, p90, p99, max, total}`` seconds of ``recs``."""
    t = np.array([r["s"] for r in recs if "s" in r])
    q = np.quantile(t, [0.5, 0.9, 0.99]).round(3).tolist()
    return dict(zip(("median", "p90", "p99"), q), max=float(t.max()), total=round(t.sum(), 1))


def _key(rec):
    return rec.get("text"), rec.get("source"), rec.get("dropped")


def compare(a, b):
    """Print the timing quantiles of runs ``a`` and ``b``; the paths whose listings differ."""
    ra = {r["path"]: r for r in map(json.loads, Path(a).read_text(encoding="utf-8").splitlines())}
    rb = {r["path"]: r for r in map(json.loads, Path(b).read_text(encoding="utf-8").splitlines())}
    print(a, quantiles(ra.values()))
    print(b, quantiles(rb.values()))
    both = sorted(ra.keys() & rb.keys())
    differ = [p for p in both if _key(ra[p]) != _key(rb[p])]
    print("tunes %d, listings differ %d" % (len(both), len(differ)))
    for p in differ:
        print("  differs", p)
    return differ


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hvsc", default="/scratch/datasets/hvsc/C64Music")
    ap.add_argument("-n", type=int, default=500)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("-j", type=int, default=2)
    ap.add_argument("--out")
    ap.add_argument("--compare", nargs=2, metavar="JSONL")
    args = ap.parse_args(argv)
    if args.compare:
        return 1 if compare(*args.compare) else 0
    paths = sample(args.hvsc, args.n, args.seed)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(args.j, maxtasksperchild=1) as pool, out.open("w", encoding="utf-8") as f:
        for rec in tqdm(pool.imap_unordered(one, paths), total=len(paths), unit="tune"):
            f.write(json.dumps(rec) + "\n")
            f.flush()
    print(quantiles(map(json.loads, out.read_text(encoding="utf-8").splitlines())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
