#!/usr/bin/env python3
"""Read-only triage of a mounted NAS share after a suspected ransomware attack.

Counts files whose first 4 KiB look encrypted (high Shannon entropy, no known
magic bytes), lists the modification-time window of those files and flags
common ransom note names. It never writes, renames or deletes anything.

Limits: compressed media (zip, jpg, mp4...) is skipped by magic bytes, but
unknown compressed formats can be false positives. Partial encryption can
hide below the 4 KiB sample. Treat the result as a hint, not a verdict.
"""
import math, os, sys, time, argparse
from collections import Counter

MAGIC = (b"PK\x03\x04", b"\xff\xd8\xff", b"\x89PNG", b"%PDF", b"GIF8", b"\x1f\x8b",
         b"7z\xbc\xaf", b"Rar!", b"RIFF", b"OggS", b"fLaC", b"ID3", b"\x00\x00\x00\x18ftyp",
         b"\x00\x00\x00\x20ftyp", b"\x1aE\xdf\xa3")
NOTE_HINTS = ("read_me", "readme", "how_to", "decrypt", "restore_files", "recover", "ransom")
ENTROPY_MIN = 7.5  # bits per byte, near 8.0 means random-looking

def entropy(b):
    if not b: return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())

def scan(root):
    res = {"files": 0, "enc": [], "notes": []}
    for d, _, names in os.walk(root):
        for n in names:
            p = os.path.join(d, n)
            res["files"] += 1
            low = n.lower()
            if low.endswith(".txt") and any(h in low for h in NOTE_HINTS):
                res["notes"].append(p)
            try:
                st = os.stat(p)
                if st.st_size < 4096: continue
                with open(p, "rb") as f: head = f.read(4096)
            except OSError:
                continue
            if head.startswith(MAGIC) or any(m in head[:16] for m in (b"ftyp",)):
                continue
            if entropy(head) >= ENTROPY_MIN:
                res["enc"].append((p, st.st_mtime))
    return res

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("root")
    r = scan(ap.parse_args().root)
    enc = r["enc"]
    pct = 100 * len(enc) / r["files"] if r["files"] else 0
    print(f"files scanned: {r['files']}  suspect (entropy>={ENTROPY_MIN}): {len(enc)} ({pct:.1f}%)")
    if enc:
        ts = sorted(t for _, t in enc)
        f = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
        print(f"suspect mtime window: {f(ts[0])} -> {f(ts[-1])}")
        print("use this window to pick the last snapshot taken BEFORE the first date")
    for p in r["notes"][:5]: print("possible ransom note:", p)
    if pct > 20 or r["notes"]:
        print("VERDICT: likely encryption. Disconnect the NAS from the network, do not write to it.")
    else:
        print("VERDICT: no strong sign. Check logs before concluding.")

if __name__ == "__main__":
    main()
