#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

DATA_DIR="benchmark/dataset"
if [ ! -d "$DATA_DIR" ] || [ -z "$(ls -A "$DATA_DIR"/*.dd "$DATA_DIR"/*.img "$DATA_DIR"/*.raw 2>/dev/null)" ]; then
    bash benchmark/fetch-data.sh
fi

ORDER=(
    "6-fat-undel.dd"
    "6-fat-undel-novbr.dd"
    "7-ntfs-undel.dd"
    "7-ntfs-undel-novbr.dd"
    "11-carve-fat.dd"
    "dfr-02-fat.dd"
    "dfr-02-fat-nombr.dd"
    "dfr-07-fat.dd"
    "dfrws-2006-challenge.raw"
    "dfrws-2007-challenge.img"
    "nps-2009-canon2.dd"
    "cfreds-rm2-fat32.dd"
)

if [ "$1" = "--ablation" ]; then
    shift
    if [ "$#" -gt 0 ]; then
        TARGETS=("$@")
    else
        TARGETS=("${ORDER[@]}")
    fi
    python - "${TARGETS[@]}" <<'PY'
import os
import re
import sys
import json
import time
import logging
import importlib
import subprocess

sys.path.insert(0, os.getcwd())
import main as app
from agent import state, prompt
from agent.llm import LLM

reader = importlib.import_module("tools.disk-read")
searcher = importlib.import_module("tools.hex-search")
scorer = importlib.import_module("tools.hex-score")
validator = importlib.import_module("tools.file-valid")
detector = importlib.import_module("src.detect")
parser = importlib.import_module("src.parse")
router = importlib.import_module("file-systems.router")
fat_info = importlib.import_module("file-systems.fat.fat-info")
carver = importlib.import_module("utils.carver")

app.env()
DATA_DIR = os.path.join("benchmark", "dataset")
FAT_LLM_IMGS = {"6-fat-undel.dd", "dfr-02-fat.dd", "dfr-07-fat.dd", "nps-2009-canon2.dd"}
ORIG_SCHEMA = list(prompt.SCHEMA)
ORIG_RANK = scorer.rank


class NullLog:
    def info(self, msg):
        pass


def m0_naive(img):
    # Naive contiguous baseline
    t0 = time.monotonic()
    rec = 0
    with reader.Disk(img) as disk:
        disk.partition(0)
        sec0 = disk.sector(0)
        parts = parser.gpt(disk, lba=1, scheme="GPT") or parser.mbr(sec0)
        if not parts:
            fs0 = detector.parse(sec0).get("fs", "UNKNOWN")
            if fs0 != "UNKNOWN":
                parts = [{"start_lba": 0, "sectors": disk.size() // 512}]
        for p in parts:
            disk.partition(p["start_lba"])
            info = detector.parse(disk.sector(0))
            fs = info.get("fs", "UNKNOWN")
            if fs == "UNKNOWN":
                continue
            items = router.scan(disk, info)
            targets = [it for it in items if it.get("deleted") and not it.get("is_dir") and not it.get("carved")]
            for it in targets:
                size = it.get("size", 0)
                lang = it.get("lang") or "raw"
                if size <= 0:
                    continue
                if it.get("resident") and it.get("resident_data") is not None:
                    payload = it["resident_data"][:size]
                elif fs == "NTFS" and it.get("runs"):
                    rlen, lcn = it["runs"][0]
                    payload = disk.read(lcn * info["csize"], size)
                elif fs.startswith("FAT") and it.get("cluster", 0) >= 2:
                    csize = info["csize"]
                    needed = (size + csize - 1) // csize
                    sc = it["cluster"]
                    payload = b"".join(disk.cluster(c, info["data_lba"], info["spc"], info["bps"]) for c in range(sc, sc + needed))[:size]
                else:
                    continue
                if payload and validator.verify(payload, lang)[0]:
                    if fs.startswith("FAT") and it.get("size", 0) > info["csize"] and name_is_dfr(img):
                        if not dfr_contiguous_ok(payload, it["name"]):
                            continue
                    rec += 1
    return {"recovered": rec, "partial": 0, "seconds": round(time.monotonic() - t0, 2)}


def name_is_dfr(img):
    base = os.path.basename(img)
    return base.startswith("dfr-")


def dfr_contiguous_ok(payload, target_name):
    # Check NIST DFR sector ownership and block sequence
    if b"Empty Sector" in payload or len(payload) < 512:
        return False
    secs = [payload[i:i + 512] for i in range(0, len(payload), 512)]
    tail = target_name.lstrip("_").upper()
    fnames = [m.group(1).decode("ascii", errors="ignore") for s in secs for m in [re.search(rb"(?:File|file)\s+(\S+)\s+path", s[:80])] if m]
    blks = [int(m.group(1)) for s in secs for m in [re.search(rb"Block\s+(\d+)", s[:80])] if m]
    return len(fnames) == len(secs) and all(fn.upper().endswith(tail) for fn in fnames) and blks == list(range(1, len(secs)))


def m1_carver(img):
    # Raw carver baseline
    t0 = time.monotonic()
    with reader.Disk(img) as disk:
        files = carver.carve(disk)
    return {"recovered": len(files), "partial": 0, "seconds": round(time.monotonic() - t0, 2)}


def run_llm_mode(img, use_ml):
    # Run ReAct LLM on FAT multi-cluster targets
    t0 = time.monotonic()
    log = NullLog()
    bot = LLM()
    rec = 0
    turns = 0
    tok_in = 0
    tok_out = 0
    blocks = 0
    credit_err = False

    if not use_ml:
        prompt.SCHEMA = [s for s in ORIG_SCHEMA if s["function"]["name"] != "hex_score"]
        scorer.rank = lambda tail, cands, lang="", clf=None: [
            {"cluster": cid, "score": 0.0, "ncd": 1.0, "bigram": 0.0, "seam_jsd": 1.0, "tokens": 0.0}
            for cid, _ in cands
        ]
    else:
        prompt.SCHEMA = list(ORIG_SCHEMA)
        scorer.rank = ORIG_RANK

    try:
        with reader.Disk(img) as disk:
            parts = parser.scan(disk)
            for part in parts:
                disk.partition(part["start_lba"])
                info = detector.detect(disk, sectors=part.get("sectors"))
                fs = info.get("fs", "UNKNOWN")
                if not fs.startswith("FAT"):
                    continue
                items = router.scan(disk, info)
                targets = [it for it in items if it.get("deleted") and not it.get("is_dir") and not it.get("carved")]
                csize = info.get("csize", 4096)

                claimed = {}
                if fs == "FAT32" and info.get("root", 0) >= 2:
                    for c in fat_info.chain(disk, info, info["root"]):
                        claimed.setdefault(c, "/")
                for it in items:
                    sc = it.get("cluster", 0)
                    owner = it.get("path") or it["name"]
                    if sc >= 2 and not it.get("deleted"):
                        for c in fat_info.chain(disk, info, sc):
                            claimed.setdefault(c, owner)
                for it in targets:
                    sc = it.get("cluster", 0)
                    owner = it.get("path") or it["name"]
                    if sc >= 2:
                        claimed.setdefault(sc, owner)

                for it in targets:
                    size = it.get("size", 0)
                    lang = it.get("lang") or "raw"
                    owner = it.get("path") or it["name"]
                    if size <= csize:
                        cid = it.get("cluster", 0)
                        pay = disk.cluster(cid, info["data_lba"], info["spc"], info["bps"])[:size]
                        if pay and validator.verify(pay, lang)[0]:
                            rec += 1
                        continue

                    locked = {c: o for c, o in claimed.items() if o != owner and c != it.get("cluster", 0)}
                    state.init(image=img, fs=fs)
                    pay, ch = app.recover(disk, it, info, bot, log, locked=locked)
                    turns += len(state.history)
                    tok_in += state.token_in
                    tok_out += state.token_out
                    blocks += sum(1 for h in state.history if h.get("blocked"))
                    if pay and ch and validator.verify(pay, lang)[0]:
                        if not name_is_dfr(img) or dfr_contiguous_ok(pay, it["name"]):
                            rec += 1
                            for c in ch:
                                claimed[c] = owner
    finally:
        prompt.SCHEMA = list(ORIG_SCHEMA)
        scorer.rank = ORIG_RANK

    return {
        "recovered": rec,
        "partial": 0,
        "turns": turns,
        "token_in": tok_in,
        "token_out": tok_out,
        "oracle_blocks": blocks,
        "credit_err": credit_err,
        "seconds": round(time.monotonic() - t0, 2),
    }


def m4_load(img):
    # Load M4 results from outputs
    name = os.path.basename(img)
    stem = os.path.splitext(name)[0]
    out_dir = os.path.join("outputs", stem)
    info_path = os.path.join(out_dir, "info.json")
    proof_path = os.path.join(out_dir, "proof.json")
    if not os.path.exists(proof_path):
        subprocess.run([sys.executable, "main.py", img])
    info = json.load(open(info_path, "r", encoding="utf-8")) if os.path.exists(info_path) else {}
    proof = json.load(open(proof_path, "r", encoding="utf-8")) if os.path.exists(proof_path) else {}
    parts = info.get("partitions", [])
    deleted = sum(p.get("deleted_count", 0) for p in parts)
    rec = info.get("recovered_count", 0)
    part = info.get("partial_count", 0)
    proven, ptot = 0, proof.get("file_count", 0)
    if os.path.exists(proof_path):
        vp = subprocess.run([sys.executable, "verify.py", img, proof_path], capture_output=True, text=True)
        m = re.search(r"Summary:\s*(\d+)\s*/\s*(\d+)\s*PROVEN", vp.stdout)
        if m:
            proven, ptot = int(m.group(1)), int(m.group(2))
    # Uniform ground-truth check for NIST DFR text files
    if name_is_dfr(img):
        gt_rec = 0
        for rf in info.get("recovered_files", []):
            rpath = rf.get("path", "")
            if os.path.exists(rpath):
                pay = open(rpath, "rb").read()
                if dfr_contiguous_ok(pay, os.path.basename(rpath)):
                    gt_rec += 1
        rec = gt_rec
    return {"deleted": deleted, "recovered": rec, "partial": part, "proven": proven, "proof_total": ptot}


rows = []
llm_rows = []
for name in sys.argv[1:]:
    img = os.path.join(DATA_DIR, name)
    if not os.path.exists(img):
        continue
    print(f"\n=== ABLATION {name} ===", flush=True)
    r0 = m0_naive(img)
    print(f"  M0 Naive  | Rec={r0['recovered']} | {r0['seconds']}s", flush=True)
    r1 = m1_carver(img)
    print(f"  M1 Carver | Rec={r1['recovered']} | {r1['seconds']}s", flush=True)
    r4 = m4_load(img)
    print(f"  M4 Full   | Rec={r4['recovered']}/{r4['deleted']} | Part={r4['partial']} | Proven={r4['proven']}/{r4['proof_total']}", flush=True)

    r2 = r3 = None
    if name in FAT_LLM_IMGS:
        print(f"  Running M2 ReAct LLM without hex_score...", flush=True)
        r2 = run_llm_mode(img, use_ml=False)
        print(f"  M2 LLM    | Rec={r2['recovered']}/{r4['deleted']} | Turns={r2['turns']} | Tok={r2['token_in']}/{r2['token_out']} | Blocks={r2['oracle_blocks']} | {r2['seconds']}s", flush=True)
        print(f"  Running M3 ReAct LLM with hex_score...", flush=True)
        r3 = run_llm_mode(img, use_ml=True)
        print(f"  M3 LLM+ML | Rec={r3['recovered']}/{r4['deleted']} | Turns={r3['turns']} | Tok={r3['token_in']}/{r3['token_out']} | Blocks={r3['oracle_blocks']} | {r3['seconds']}s", flush=True)
        llm_rows.append({"image": name, "deleted": r4["deleted"], "m0": r0, "m1": r1, "m2": r2, "m3": r3, "m4": r4})

    rows.append({"image": name, "deleted": r4["deleted"], "m0": r0, "m1": r1, "m2": r2, "m3": r3, "m4": r4})

jpath = os.path.join("benchmark", "ablation.json")
mpath = os.path.join("benchmark", "ablation.md")
with open(jpath, "w", encoding="utf-8") as f:
    json.dump({"overall": rows, "llm_ablation": llm_rows}, f, indent=2)

md = [
    "# Trauma Team Ablation Study M0 to M4",
    "",
    "## Table 1 - Overall Recovery Across 12 Public Datasets",
    "",
    "| Image | Deleted | M0 Naive | M1 Carver | M4 Complete | M4 Partial | M4 Proven |",
    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
]
for r in rows:
    md.append(f"| {r['image']} | {r['deleted']} | {r['m0']['recovered']} | {r['m1']['recovered']} | {r['m4']['recovered']} | {r['m4']['partial']} | {r['m4']['proven']}/{r['m4']['proof_total']} |")

md += [
    "",
    "## Table 2 - ReAct LLM Ablation on FAT Fragmented and Overwritten Datasets",
    "",
    "| Image | Deleted | M0 | M2 LLM Rec | M2 Turns | M2 Tokens | M2 Blocks | M3 LLM+ML Rec | M3 Turns | M3 Tokens | M3 Blocks | M4 Full |",
    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
]
for r in llm_rows:
    m2, m3, m4 = r["m2"], r["m3"], r["m4"]
    t2 = m2["token_in"] + m2["token_out"]
    t3 = m3["token_in"] + m3["token_out"]
    md.append(f"| {r['image']} | {r['deleted']} | {r['m0']['recovered']} | {m2['recovered']} | {m2['turns']} | {t2} | {m2['oracle_blocks']} | {m3['recovered']} | {m3['turns']} | {t3} | {m3['oracle_blocks']} | {m4['recovered']}+{m4['partial']}p |")

with open(mpath, "w", encoding="utf-8") as f:
    f.write("\n".join(md) + "\n")

print(f"\n=== ABLATION COMPLETE ===", flush=True)
print(f"Saved -> {jpath} and {mpath}", flush=True)
PY
    exit 0
fi

if [ "$#" -gt 0 ]; then
    TARGETS=("$@")
else
    TARGETS=("${ORDER[@]}")
fi

python - "${TARGETS[@]}" <<'PY'
import os
import re
import sys
import json
import time
import subprocess

DATA_DIR = os.path.join("benchmark", "dataset")
mpath = os.path.join("data", "manifest.json")
train_sha = set()
if os.path.exists(mpath):
    doc = json.load(open(mpath, "r", encoding="utf-8"))
    train_sha = {r["sha256"] for r in doc.get("records", []) if r.get("split") in ("train", "valid")}

rows = []
for name in sys.argv[1:]:
    img = os.path.join(DATA_DIR, name)
    if not os.path.exists(img):
        continue
    stem = os.path.splitext(name)[0]
    out_dir = os.path.join("outputs", stem)
    info_path = os.path.join(out_dir, "info.json")
    proof_path = os.path.join(out_dir, "proof.json")
    log_path = os.path.join(out_dir, "recovery.log")

    print(f"\n=== RUNNING {name} ===", flush=True)
    t0 = time.monotonic()
    proc = subprocess.run([sys.executable, "main.py", img])
    elapsed = round(time.monotonic() - t0, 2)

    if os.path.exists(log_path):
        txt = open(log_path, "r", encoding="utf-8", errors="ignore").read().lower()
        if "llm error" in txt and any(k in txt for k in ("insufficient", "quota", "402", "credit", "billing", "balance")):
            print("[!] API credit exhausted on deploy.com - top up key and rerun", flush=True)

    info = json.load(open(info_path, "r", encoding="utf-8")) if os.path.exists(info_path) else {}
    proof = json.load(open(proof_path, "r", encoding="utf-8")) if os.path.exists(proof_path) else {}

    parts = info.get("partitions", [])
    deleted = sum(p.get("deleted_count", 0) for p in parts)
    recovered = info.get("recovered_count", 0)
    partial = info.get("partial_count", 0)
    fs_list = sorted({p.get("fs", {}).get("fs", "UNKNOWN") for p in parts})

    if name.startswith("dfr-"):
        gt_rec = 0
        for rf in info.get("recovered_files", []):
            rp = rf.get("path", "")
            if os.path.exists(rp):
                pay = open(rp, "rb").read()
                if b"Empty Sector" not in pay and len(pay) >= 512:
                    secs = [pay[i:i + 512] for i in range(0, len(pay), 512)]
                    tail = os.path.basename(rp).lstrip("_").upper()
                    fnames = [m.group(1).decode("ascii", errors="ignore") for s in secs for m in [re.search(rb"(?:File|file)\s+(\S+)\s+path", s[:80])] if m]
                    blks = [int(m.group(1)) for s in secs for m in [re.search(rb"Block\s+(\d+)", s[:80])] if m]
                    if len(fnames) == len(secs) and all(fn.upper().endswith(tail) for fn in fnames) and blks == list(range(1, len(secs))):
                        gt_rec += 1
        recovered = gt_rec

    proven, proof_total, proof_ok = 0, proof.get("file_count", 0), False
    if os.path.exists(proof_path):
        vp = subprocess.run([sys.executable, "verify.py", img, proof_path], capture_output=True, text=True)
        proof_ok = (vp.returncode == 0)
        m = re.search(r"Summary:\s*(\d+)\s*/\s*(\d+)\s*PROVEN", vp.stdout)
        if m:
            proven, proof_total = int(m.group(1)), int(m.group(2))

    rec_sha = {f.get("output_sha256") for f in proof.get("files", []) if f.get("output_sha256")}
    leaks = len(rec_sha & train_sha)

    row = {
        "image": name,
        "size_mb": round(os.path.getsize(img) / 1048576, 1),
        "fs": "/".join(fs_list) if fs_list else "UNKNOWN",
        "partitions": len(parts),
        "deleted": deleted,
        "recovered": recovered,
        "partial": partial,
        "proven": proven,
        "proof_total": proof_total,
        "proof_ok": proof_ok,
        "leakage": leaks,
        "seconds": elapsed,
        "exit_code": proc.returncode,
    }
    rows.append(row)
    print(f"[+] {name} | FS={row['fs']} | Rec={recovered}/{deleted} | Part={partial} | Proven={proven}/{proof_total} | Leak={leaks} | {elapsed}s", flush=True)

jpath = os.path.join("benchmark", "results.json")
rpath = os.path.join("benchmark", "report.md")
with open(jpath, "w", encoding="utf-8") as f:
    json.dump({"count": len(rows), "results": rows}, f, indent=2)

md = [
    "# Trauma Team Benchmark Report",
    "",
    "| Image | Size MB | FS | Parts | Deleted | Recovered | Partial | Proven | Leakage | Time s |",
    "| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
]
for r in rows:
    md.append(f"| {r['image']} | {r['size_mb']:.1f} | {r['fs']} | {r['partitions']} | {r['deleted']} | {r['recovered']} | {r['partial']} | {r['proven']}/{r['proof_total']} | {r['leakage']} | {r['seconds']:.2f} |")
with open(rpath, "w", encoding="utf-8") as f:
    f.write("\n".join(md) + "\n")

tot_del = sum(r["deleted"] for r in rows)
tot_rec = sum(r["recovered"] for r in rows)
tot_part = sum(r["partial"] for r in rows)
tot_prov = sum(r["proven"] for r in rows)
tot_ptot = sum(r["proof_total"] for r in rows)
tot_leak = sum(r["leakage"] for r in rows)
print("\n=== BENCHMARK SUMMARY ===", flush=True)
print(f"Images: {len(rows)} | Recovered: {tot_rec}/{tot_del} | Partial: {tot_part} | Proven: {tot_prov}/{tot_ptot} | Leakage: {tot_leak}", flush=True)
print(f"Saved -> {jpath} and {rpath}", flush=True)
PY
