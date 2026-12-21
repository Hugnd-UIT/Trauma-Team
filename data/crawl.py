import io
import os
import ast
import json
import shutil
import random
import hashlib
import zipfile
import argparse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))

EXTS = {
    ".c": "c", ".h": "h", ".cpp": "cpp", ".cs": "cs", ".py": "py",
    ".rs": "rs", ".go": "go", ".js": "js", ".ts": "ts", ".java": "java",
    ".json": "json", ".txt": "txt", ".png": "png", ".jpg": "jpg", ".jpeg": "jpg",
    ".pdf": "pdf", ".doc": "doc", ".xls": "xls", ".ppt": "ppt",
    ".docx": "docx", ".xlsx": "xlsx", ".pptx": "pptx", ".zip": "zip"
}

REPOS = [
    ("redis", "https://github.com/redis/redis/archive/refs/heads/unstable.zip"),
    ("nlohmann_json", "https://github.com/nlohmann/json/archive/refs/heads/develop.zip"),
    ("newtonsoft_json", "https://github.com/JamesNK/Newtonsoft.Json/archive/refs/heads/master.zip"),
    ("werkzeug", "https://github.com/pallets/werkzeug/archive/refs/heads/main.zip"),
    ("fastapi", "https://github.com/fastapi/fastapi/archive/refs/heads/master.zip"),
    ("ripgrep", "https://github.com/BurntSushi/ripgrep/archive/refs/heads/master.zip"),
    ("tokio", "https://github.com/tokio-rs/tokio/archive/refs/heads/master.zip"),
    ("gin", "https://github.com/gin-gonic/gin/archive/refs/heads/master.zip"),
    ("cobra", "https://github.com/spf13/cobra/archive/refs/heads/main.zip"),
    ("fiber", "https://github.com/gofiber/fiber/archive/refs/heads/main.zip"),
    ("express", "https://github.com/expressjs/express/archive/refs/heads/master.zip"),
    ("axios", "https://github.com/axios/axios/archive/refs/heads/v1.x.zip"),
    ("lodash", "https://github.com/lodash/lodash/archive/refs/heads/main.zip"),
    ("zod", "https://github.com/colinhacks/zod/archive/refs/heads/main.zip"),
    ("schemastore", "https://github.com/SchemaStore/schemastore/archive/refs/heads/master.zip"),
    ("gson", "https://github.com/google/gson/archive/refs/heads/main.zip"),
    ("guava", "https://github.com/google/guava/archive/refs/heads/master.zip"),
    ("python_docx", "https://github.com/python-openxml/python-docx/archive/refs/heads/master.zip"),
    ("mammoth", "https://github.com/mwilliamson/python-mammoth/archive/refs/heads/master.zip"),
    ("pandoc", "https://github.com/jgm/pandoc/archive/refs/heads/main.zip"),
    ("python_pptx", "https://github.com/scanny/python-pptx/archive/refs/heads/master.zip"),
    ("closedxml", "https://github.com/ClosedXML/ClosedXML/archive/refs/heads/develop.zip")
]

GOVDOCS = "https://digitalcorpora.s3.amazonaws.com/corpora/files/govdocs1/zipfiles/{idx:03d}.zip"


def valid(blob, kind):
    # Verify real file structure
    if kind in ("zip", "docx", "xlsx", "pptx"):
        if not blob.startswith(b"PK\x03\x04"):
            return False
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                if zf.testzip() is not None:
                    return False
                prefix = {"docx": "word/", "xlsx": "xl/", "pptx": "ppt/"}.get(kind)
                if prefix and not any(n.startswith(prefix) for n in zf.namelist()):
                    return False
            return True
        except Exception:
            return False

    if kind in ("doc", "xls", "ppt"):
        return blob.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")

    if kind == "pdf":
        return blob.startswith(b"%PDF-") and b"%%EOF" in blob[-1024:]

    if kind in ("jpg", "png"):
        sig = b"\xFF\xD8\xFF" if kind == "jpg" else b"\x89PNG\r\n\x1a\n"
        if not blob.startswith(sig):
            return False
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(blob))
            img.load()
            return True
        except Exception:
            return False

    if b"\x00" in blob:
        return False
    try:
        text = blob.decode("utf-8")
    except Exception:
        return False

    if kind == "json":
        try:
            json.loads(text)
            return True
        except Exception:
            return False
    if kind == "py":
        try:
            ast.parse(text)
            return True
        except Exception:
            return False
    if kind == "txt":
        return not any(b < 32 and b not in (9, 10, 13) for b in blob)
    return True


def fetch(url, dest):
    # Stream download archive
    req = urllib.request.Request(url, headers={"User-Agent": "TraumaTeam-Crawler/1.0"})
    with urllib.request.urlopen(req, timeout=180) as res, open(dest, "wb") as out:
        total = int(res.headers.get("Content-Length") or 0)
        done = 0
        while True:
            buf = res.read(1048576)
            if not buf:
                break
            out.write(buf)
            done += len(buf)
            if total:
                pct = done * 100 // total
                print(f"\r  downloading {done / 1048576:.1f}/{total / 1048576:.1f} MB ({pct}%)", end="", flush=True)
    if total:
        print(flush=True)


def collect(archive, tag, pool, seen, raw_dir, limit, min_sz, max_sz):
    # Extract unique valid files
    added = 0
    try:
        zf = zipfile.ZipFile(archive, "r")
    except Exception as e:
        print(f"  [!] skip {tag}: {e}", flush=True)
        return 0

    with zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size < min_sz or info.file_size > max_sz:
                continue
            ext = os.path.splitext(info.filename)[1].lower()
            kind = EXTS.get(ext)
            if not kind or len(pool[kind]) >= limit:
                continue
            try:
                blob = zf.read(info.filename)
            except Exception:
                continue
            if len(blob) < min_sz or len(blob) > max_sz or not valid(blob, kind):
                continue
            sha = hashlib.sha256(blob).hexdigest()
            if sha in seen:
                continue
            seen.add(sha)
            out_dir = os.path.join(raw_dir, kind)
            os.makedirs(out_dir, exist_ok=True)
            path = os.path.join(out_dir, f"{sha[:12]}.{kind}")
            with open(path, "wb") as f:
                f.write(blob)
            pool[kind].append({"sha256": sha, "size": len(blob), "source": tag, "path": path})
            added += 1
    return added


def split(pool, out_root, counts=None, seed=42):
    # Stratified file-level split with optional exact split counts
    rng = random.Random(seed)
    names = ("train", "valid", "test")
    for s in names:
        d = os.path.join(out_root, s)
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(d, exist_ok=True)

    summary = {s: {"files": 0, "bytes": 0, "by_ext": {}} for s in names}
    records = []
    hashes = {s: set() for s in names}

    # Build per-class quotas for exact balanced counts
    kinds = sorted(k for k, v in pool.items() if v)
    plan = {}
    if counts and len(counts) == 3:
        t_tr, t_va, t_te = counts
        non_zip = [k for k in kinds if k != "zip"]
        all_k = non_zip + (["zip"] if "zip" in pool else [])
        n_cls = len(all_k)
        # Allocate valid & test evenly per class, train gets remainder
        base_va, rem_va = divmod(t_va, n_cls)
        base_te, rem_te = divmod(t_te, n_cls)
        base_tot, rem_tot = divmod(t_tr + t_va + t_te, n_cls)
        for i, k in enumerate(all_k):
            ktot = base_tot + (1 if i < rem_tot else 0)
            kva = base_va + (1 if i < rem_va else 0)
            kte = base_te + (1 if i < rem_te else 0)
            ktr = ktot - kva - kte
            plan[k] = (ktr, kva, kte)

    for kind in kinds:
        items = list(pool[kind])
        rng.shuffle(items)
        n = len(items)
        if kind in plan:
            p_tr, p_va, p_te = plan[kind]
            need = p_tr + p_va + p_te
            items = items[:need]
            n = len(items)
            if n == need:
                n_train, n_val, n_test = p_tr, p_va, p_te
            else:
                n_val = min(p_va, max(1, n // 6)) if n >= 3 else 0
                n_test = min(p_te, max(1, n // 6)) if n >= 2 else 0
                n_train = max(1, n - n_val - n_test)
        elif n >= 3:
            n_val = max(1, int(round(n * 0.15)))
            n_test = max(1, int(round(n * 0.15)))
            n_train = max(1, n - n_val - n_test)
        elif n == 2:
            n_train, n_val, n_test = 1, 0, 1
        else:
            n_train, n_val, n_test = 1, 0, 0

        buckets = [
            ("train", items[:n_train]),
            ("valid", items[n_train:n_train + n_val]),
            ("test", items[n_train + n_val:])
        ]

        for sname, group in buckets:
            summary[sname]["by_ext"][kind] = len(group)
            for item in group:
                dst_dir = os.path.join(out_root, sname, kind)
                os.makedirs(dst_dir, exist_ok=True)
                dst = os.path.join(dst_dir, os.path.basename(item["path"]))
                shutil.move(item["path"], dst)
                hashes[sname].add(item["sha256"])
                summary[sname]["files"] += 1
                summary[sname]["bytes"] += item["size"]
                records.append({
                    "split": sname,
                    "ext": kind,
                    "file": os.path.relpath(dst, out_root).replace("\\", "/"),
                    "size": item["size"],
                    "sha256": item["sha256"],
                    "source": item["source"]
                })

    # Verify zero leakage
    assert not (hashes["train"] & hashes["valid"]), "Leakage between train and valid"
    assert not (hashes["train"] & hashes["test"]), "Leakage between train and test"
    assert not (hashes["valid"] & hashes["test"]), "Leakage between valid and test"

    return summary, records, plan


def fill_zips(summary, records, out_root, limit, min_sz, seed=42, plan=None):
    # Pack split-isolated deflate ZIPs if under limit
    rng = random.Random(seed + 7)
    if plan and "zip" in plan:
        targets = {"train": plan["zip"][0], "valid": plan["zip"][1], "test": plan["zip"][2]}
    else:
        targets = {"valid": int(round(limit * 0.15)), "test": int(round(limit * 0.15))}
        targets["train"] = limit - targets["valid"] - targets["test"]
    used_sha = {r["sha256"] for r in records}

    for sname in ("train", "valid", "test"):
        cur = summary[sname]["by_ext"].get("zip", 0)
        need = targets[sname] - cur
        if need <= 0:
            continue
        cands = [os.path.join(out_root, r["file"]) for r in records if r["split"] == sname and r["ext"] not in ("zip", "docx", "xlsx", "pptx")]
        if len(cands) < 2:
            continue
        zdir = os.path.join(out_root, sname, "zip")
        os.makedirs(zdir, exist_ok=True)
        for _ in range(need * 3):
            if cur >= targets[sname]:
                break
            pick = rng.sample(cands, min(len(cands), rng.randint(2, 5)))
            bio = io.BytesIO()
            with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for p in pick:
                    zf.write(p, arcname=os.path.basename(p))
            blob = bio.getvalue()
            if len(blob) < min_sz:
                continue
            sha = hashlib.sha256(blob).hexdigest()
            if sha in used_sha:
                continue
            used_sha.add(sha)
            dst = os.path.join(zdir, f"{sha[:12]}.zip")
            with open(dst, "wb") as f:
                f.write(blob)
            cur += 1
            summary[sname]["by_ext"]["zip"] = cur
            summary[sname]["files"] += 1
            summary[sname]["bytes"] += len(blob)
            records.append({
                "split": sname,
                "ext": "zip",
                "file": os.path.relpath(dst, out_root).replace("\\", "/"),
                "size": len(blob),
                "sha256": sha,
                "source": f"packed_{sname}"
            })


def run(govdocs=2, gov_start=0, limit=50, counts=None, min_sz=8192, max_sz=5 * 1024 * 1024, seed=42, extra=None, resume=False):
    # Crawl sources and build splits
    raw_dir = os.path.join(ROOT, "raw")
    tmp_dir = os.path.join(raw_dir, "_tmp")
    os.makedirs(tmp_dir, exist_ok=True)

    n_kinds = len(set(EXTS.values()))
    if counts:
        limit = max(limit, (sum(counts) + n_kinds - 1) // n_kinds)

    pool = {k: [] for k in sorted(set(EXTS.values()))}
    seen = set()

    # Load existing split files when resuming
    if resume:
        mpath = os.path.join(ROOT, "manifest.json")
        src_map = {}
        if os.path.exists(mpath):
            try:
                old = json.load(open(mpath, "r", encoding="utf-8"))
                src_map = {r["sha256"]: r.get("source", "cached") for r in old.get("records", [])}
            except Exception:
                pass
        for sname in ("train", "valid", "test"):
            sdir = os.path.join(ROOT, sname)
            if not os.path.isdir(sdir):
                continue
            for r, _, fns in os.walk(sdir):
                for fn in fns:
                    ext = os.path.splitext(fn)[1].lower()
                    kind = EXTS.get(ext)
                    if not kind or len(pool[kind]) >= limit:
                        continue
                    fp = os.path.join(r, fn)
                    blob = open(fp, "rb").read()
                    sha = hashlib.sha256(blob).hexdigest()
                    if sha in seen:
                        continue
                    seen.add(sha)
                    od = os.path.join(raw_dir, kind)
                    os.makedirs(od, exist_ok=True)
                    dst = os.path.join(od, f"{sha[:12]}.{kind}")
                    shutil.copy2(fp, dst)
                    pool[kind].append({"sha256": sha, "size": len(blob), "source": src_map.get(sha, "cached"), "path": dst})

    sources = []

    for i in range(gov_start, gov_start + govdocs):
        sources.append((f"govdocs_{i:03d}", GOVDOCS.format(idx=i)))
    sources.extend(REPOS)

    for tag, url in sources:
        if all(len(v) >= limit for v in pool.values()):
            break
        zpath = os.path.join(tmp_dir, f"{tag}.zip")
        print(f"[+] Fetching {tag} ...", flush=True)
        try:
            fetch(url, zpath)
            got = collect(zpath, tag, pool, seen, raw_dir, limit, min_sz, max_sz)
            print(f"    extracted {got} unique valid files", flush=True)
        except Exception as e:
            print(f"  [!] failed {tag}: {e}", flush=True)
        finally:
            if os.path.exists(zpath):
                os.remove(zpath)

    # Optional local extra folder
    if extra and os.path.isdir(extra):
        for r, _, fns in os.walk(extra):
            for fn in fns:
                ext = os.path.splitext(fn)[1].lower()
                kind = EXTS.get(ext)
                if not kind or len(pool[kind]) >= limit:
                    continue
                fp = os.path.join(r, fn)
                sz = os.path.getsize(fp)
                if sz < min_sz or sz > max_sz:
                    continue
                blob = open(fp, "rb").read()
                if not valid(blob, kind):
                    continue
                sha = hashlib.sha256(blob).hexdigest()
                if sha in seen:
                    continue
                seen.add(sha)
                od = os.path.join(raw_dir, kind)
                os.makedirs(od, exist_ok=True)
                dst = os.path.join(od, f"{sha[:12]}.{kind}")
                with open(dst, "wb") as f:
                    f.write(blob)
                pool[kind].append({"sha256": sha, "size": len(blob), "source": "local", "path": dst})

    summary, records, plan = split(pool, ROOT, counts=counts, seed=seed)
    fill_zips(summary, records, ROOT, limit, min_sz, seed=seed, plan=plan)
    if os.path.exists(raw_dir):
        shutil.rmtree(raw_dir)

    manifest = {
        "seed": seed,
        "counts": counts,
        "min_bytes": min_sz,
        "max_bytes": max_sz,
        "limit_per_ext": limit,
        "sources": [url for _, url in sources],
        "summary": summary,
        "records": records
    }
    mpath = os.path.join(ROOT, "manifest.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print("\n=== DATASET READY ===", flush=True)
    for s in ("train", "valid", "test"):
        st = summary[s]
        print(f"  {s:5s}: {st['files']:4d} files | {st['bytes'] / 1048576:6.1f} MB", flush=True)
    print("\nPer-extension counts (train / valid / test):", flush=True)
    for kind in sorted(pool):
        tr = summary["train"]["by_ext"].get(kind, 0)
        va = summary["valid"]["by_ext"].get(kind, 0)
        te = summary["test"]["by_ext"].get(kind, 0)
        print(f"  {kind:5s}: {tr:3d} / {va:2d} / {te:2d}  (total={tr + va + te})", flush=True)
    print(f"  manifest -> {mpath}", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Crawl and split real multi-format forensic dataset")
    ap.add_argument("--govdocs", type=int, default=2, help="Number of Govdocs1 zip packs to fetch (default 2)")
    ap.add_argument("--gov-start", type=int, default=0, help="Starting Govdocs1 pack index (default 0)")
    ap.add_argument("--limit", type=int, default=55, help="Max files per extension (default 55)")
    ap.add_argument("--counts", type=str, default="800,200,200", help="Exact train,valid,test file counts (default 800,200,200)")
    ap.add_argument("--min-bytes", type=int, default=8192, help="Min file size in bytes (default 8192)")
    ap.add_argument("--max-bytes", type=int, default=5 * 1024 * 1024, help="Max file size in bytes (default 5MB)")
    ap.add_argument("--seed", type=int, default=42, help="Random seed for stratified split")
    ap.add_argument("--extra", type=str, default=None, help="Optional local folder to include")
    ap.add_argument("--resume", action="store_true", help="Keep existing split files and only fill missing classes")
    args = ap.parse_args()
    counts = tuple(int(x) for x in args.counts.split(",")) if args.counts else None
    run(args.govdocs, args.gov_start, args.limit, counts, args.min_bytes, args.max_bytes, args.seed, args.extra, args.resume)
