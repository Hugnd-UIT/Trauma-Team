import os
import sys
import time
import json
import shutil
import importlib

from agent.llm import LLM
from agent import state, prompt, loop
from utils.logger import setup

reader = importlib.import_module("tools.disk-read")
scorer = importlib.import_module("tools.hex-score")
validator = importlib.import_module("tools.file-valid")
exporter = importlib.import_module("tools.file-export")
detector = importlib.import_module("src.detect")
builder = importlib.import_module("src.build")
parser = importlib.import_module("src.parse")
anomaly = importlib.import_module("src.anomaly")
proof = importlib.import_module("src.proof")
router = importlib.import_module("file-systems.router")
fat_info = importlib.import_module("file-systems.fat.fat-info")
solver = importlib.import_module("tools.stream-solve")
carver = importlib.import_module("utils.carver")


def extract(disk, runs, spc, bps):
    # Read NTFS runs
    csize = spc * bps
    return b"".join(disk.read(lcn * csize, rlen * csize) for rlen, lcn in runs)


def report(img, parts, results, out_root="outputs", partials=None):
    # Write JSON report
    os.makedirs(out_root, exist_ok=True)
    path = os.path.join(out_root, "info.json")

    doc = {
        "image": img,
        "partitions": parts,
        "total_items": sum(p.get("total_items", 0) for p in parts),
        "recovered_count": len(results),
        "recovered_files": results,
    }

    if partials:
        doc["partial_count"] = len(partials)
        doc["partial_files"] = partials

    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)


def run(img, mode="full", banner=""):
    # Initialize output dirs
    try:
        sys.stdout.write("\033(B\033)B\017\033[0m")
        sys.stdout.flush()
    except Exception:
        pass

    stem = os.path.splitext(os.path.basename(img))[0] or "default"
    tag = stem if mode == "full" else f"{stem}-{mode}"
    out_root = os.path.join("outputs", tag)
    rec_dir = os.path.join(out_root, "recovered")
    part_dir = os.path.join(out_root, "partial")

    for d in (rec_dir, part_dir):
        if os.path.exists(d):
            shutil.rmtree(d)

    os.makedirs(rec_dir, exist_ok=True)

    for stale in ("chain.json", "recovery.log", "proof.json"):
        path = os.path.join(out_root, stale)
        if os.path.exists(path):
            os.remove(path)

    log = setup(os.path.join(out_root, "recovery.log"))
    for line in banner.strip().splitlines():
        log.info(line)

    orig_schema = list(prompt.SCHEMA)
    orig_rank = scorer.rank

    if mode == "with-llm-no-ml":
        prompt.SCHEMA = [s for s in orig_schema if s["function"]["name"] != "hex_score"]
        scorer.rank = lambda tail, cands, lang="", clf=None: [
            {"cluster": cid, "score": 0.0, "ncd": 1.0, "bigram": 0.0, "seam_jsd": 1.0, "tokens": 0.0}
            for cid, _ in cands
        ]

    # Scan disk partitions
    try:
        with reader.Disk(img) as disk:
            if mode == "carver":
                parts = [{"index": 1, "start_lba": 0, "sectors": disk.size() // 512, "scheme": "RAW"}]
            elif mode == "native":
                disk.partition(0)
                sec0 = disk.sector(0)
                parts = parser.gpt(disk, lba=1, scheme="GPT") or parser.mbr(sec0)
                if not parts and detector.parse(sec0).get("fs", "UNKNOWN") != "UNKNOWN":
                    parts = [{"index": 1, "start_lba": 0, "sectors": disk.size() // 512, "scheme": "RAW"}]
            else:
                parts = parser.scan(disk)

            log.info(f"Image: {img}")
            log.info(f"Mode: {mode}")
            log.info(f"Output directory: {out_root}")

            if parts and (len(parts) > 1 or parts[0].get("scheme") in ("MBR", "GPT", "GPT_BACKUP", "RECOVERED")):
                log.info(f"Partition table: {parts[0].get('scheme')} - {len(parts)} partition")
                for i, p in enumerate(parts):
                    prefix = "└──" if i == len(parts) - 1 else "├──"
                    label = p.get("name") or f"Partition {p['index']}"
                    log.info(f"{prefix} {label}: {p.get('fs', 'UNKNOWN')} at LBA {p['start_lba']}")

            recovered = 0
            deleted_total = 0
            llm_turns = 0
            llm_tokens = 0
            llm_blocks = 0
            results = []
            partials = []
            proofs = []
            reports = []

            # Process each partition
            for part in parts:
                disk.partition(part["start_lba"])

                if mode == "carver":
                    info = {"fs": "UNKNOWN"}
                elif mode == "native":
                    info = detector.parse(disk.sector(0))
                else:
                    info = detector.detect(disk, sectors=part.get("sectors"))

                fs = info.get("fs", "UNKNOWN")
                label = part.get("name") or f"partition {part['index']}"

                if len(parts) > 1 or part.get("scheme") in ("MBR", "GPT", "GPT_BACKUP", "RECOVERED"):
                    log.info(f"=== Processing {label} [{fs}] at LBA {part['start_lba']} ===")
                else:
                    log.info(f"File system: {fs}")

                if info.get("recovered"):
                    log.info(f"[+] Volume metadata recovered via {info['recovered']}")

                if mode == "native" and fs == "UNKNOWN":
                    continue

                state.init(image=img, fs=fs)
                items = carver.carve(disk) if mode == "carver" else router.scan(disk, info)
                log.info(f"Directory: {len(items)}")

                issues = [] if mode in ("native", "carver") else anomaly.detect(disk, info, items)
                if issues:
                    log.info(f"[!] FS anomalies detected: {len(issues)}")
                    for iss in issues:
                        log.info(f"    - [{iss['severity'].upper()}] {iss['type']} {iss['target']}: {iss['detail']}")

                visible = [it for it in items if not it["name"].startswith("$")]
                for line in builder.render(builder.tree(visible)):
                    log.info(line)

                targets = [it for it in items if it.get("deleted") and not it.get("is_dir")]
                if mode == "native":
                    targets = [it for it in targets if not it.get("carved")]

                deleted_total += len(targets)

                # Run joint FAT solver
                claimed = {}
                joint_res = {}

                if fs.startswith("FAT") and mode != "carver":
                    active_locked = {}

                    if fs == "FAT32" and info.get("root", 0) >= 2:
                        for c in fat_info.chain(disk, info, info["root"]):
                            active_locked.setdefault(c, "/")

                    for it in items:
                        sc = it.get("cluster", 0)
                        owner = it.get("path") or it["name"]
                        if sc < 2:
                            continue
                        if not it.get("deleted"):
                            for c in fat_info.chain(disk, info, sc):
                                active_locked.setdefault(c, owner)

                    claimed.update(active_locked)

                    for it in targets:
                        sc = it.get("cluster", 0)
                        owner = it.get("path") or it["name"]
                        if sc >= 2:
                            claimed.setdefault(sc, owner)

                    csize = info.get("csize", 4096)
                    targets.sort(key=lambda it: (0 if it.get("size", 0) <= csize else 1, it.get("size", 0), it.get("cluster", 0)))
                    multi = [it for it in targets if it.get("size", 0) > csize]

                    if multi and mode in ("full", "no-llm-with-ml"):
                        t0 = time.monotonic()
                        joint_res = solver.joint(disk, info, multi, active_locked)
                        solved_cnt = sum(1 for _, _, st in joint_res.values() if st in ("ok", "joint"))
                        if solved_cnt:
                            log.info(f"[+] Joint solver resolved {solved_cnt}/{len(multi)} files - {time.monotonic() - t0:.2f}s")

                bot = LLM() if mode in ("full", "with-llm-no-ml", "llm-ml") else None

                preport = {
                    "index": part["index"],
                    "label": label,
                    "start_lba": part["start_lba"],
                    "fs": info,
                    "total_items": len(items),
                    "deleted_count": len(targets),
                    "recovered_count": 0,
                    "anomalies": issues
                }
                reports.append(preport)
                report(img, reports, results, out_root=out_root, partials=partials)

                # Recover deleted files
                for item in targets:
                    name = item["name"]
                    owner = item.get("path") or name
                    size = item.get("size", 0)
                    lang = item.get("lang") or "raw"

                    chain = []
                    payload = b""
                    salvaged = None
                    method = "unknown"

                    log.info(f"=== Processing: {name} - {size} bytes - lang: {lang} ===")

                    if item.get("carved") and item.get("payload") is not None:
                        payload = item["payload"]
                        chain = [item.get("cluster", 0)]
                        method = "carve"
                        log.info(f"Method: Binary raw carve - {lang}")

                    elif item.get("resident") and item.get("resident_data") is not None:
                        payload = item["resident_data"][:size]
                        chain = ["Resident"]
                        method = "ntfs-resident"
                        log.info("Method: NTFS single cluster")

                    elif fs == "NTFS" and item.get("runs"):
                        if mode == "native":
                            _, lcn = item["runs"][0]
                            payload = disk.read(lcn * info["csize"], size)
                            chain = [lcn]
                        else:
                            payload = extract(disk, item["runs"], info["spc"], info["bps"])[:size]
                            chain = [c for rlen, lcn in item["runs"] for c in range(lcn, lcn + rlen)]
                        method = "ntfs-runs"
                        log.info("Method: NTFS multi clusters")

                    elif fs.startswith("FAT") and size <= info["csize"]:
                        cid = item.get("cluster", 0)
                        if mode != "native" and cid in claimed and claimed[cid] != owner:
                            log.info(f"[!] Cross-linked cluster {cid} owned by {claimed[cid]} - skipping")
                        elif cid >= 2:
                            payload = disk.cluster(cid, info["data_lba"], info["spc"], info["bps"])[:size]
                            chain = [cid]
                            method = "fat-single"
                            log.info("Method: FAT single cluster")

                    elif fs.startswith("FAT") and size > info["csize"]:
                        sc = item.get("cluster", 0)

                        if mode == "native":
                            needed = (size + info["csize"] - 1) // info["csize"]
                            if sc >= 2:
                                chain = list(range(sc, sc + needed))
                                payload = b"".join(disk.cluster(c, info["data_lba"], info["spc"], info["bps"]) for c in chain)[:size]
                                method = "native"
                                log.info("Method: FAT naive contiguous")

                        elif mode in ("with-llm-no-ml", "llm-ml"):
                            locked = {c: o for c, o in claimed.items() if o != owner and c != sc}
                            method = "llm"
                            log.info(f"Method: FAT multi clusters - {mode}")
                            state.init(image=img, fs=fs)
                            payload, chain = loop.recover(disk, item, info, bot, log, locked=locked)
                            llm_turns += len(state.history)
                            llm_tokens += state.token_in + state.token_out
                            llm_blocks += sum(1 for h in state.history if h.get("blocked"))

                        else:
                            j_payload, j_chain, j_status = joint_res.get(owner, (b"", [], "miss"))

                            if j_status in ("ok", "joint") and j_payload:
                                payload, chain = j_payload, j_chain
                                method = "joint" if j_status == "joint" else "solver"
                                tag_m = "FAT joint conflict-aware solver" if j_status == "joint" else "FAT ML-guided solver"
                                log.info(f"Method: {tag_m} - {solver.runs(chain)} runs")

                            elif mode == "no-llm-with-ml":
                                locked = {c: o for c, o in claimed.items() if o != owner}
                                log.info("Method: Skipping LLM - running partial salvage")
                                salvaged = solver.salvage(disk, info, item, locked=locked)

                            elif sc in claimed and claimed[sc] != owner:
                                locked = {c: o for c, o in claimed.items() if o != owner}
                                log.info(f"[!] Cross-linked start cluster {sc} owned by {claimed[sc]} - skipping to salvage")
                                salvaged = solver.salvage(disk, info, item, locked=locked)

                            else:
                                locked = {c: o for c, o in claimed.items() if o != owner}
                                seed = j_chain if j_chain and len(j_chain) > 1 else None
                                method = "llm"
                                log.info("Method: FAT multi clusters")
                                state.init(image=img, fs=fs)
                                payload, chain = loop.recover(disk, item, info, bot, log, locked=locked, seed_chain=seed)
                                llm_turns += len(state.history)
                                llm_tokens += state.token_in + state.token_out
                                llm_blocks += sum(1 for h in state.history if h.get("blocked"))
                                if not chain or not payload:
                                    salvaged = solver.salvage(disk, info, item, locked=locked)

                        if chain:
                            log.info(f"Final chain: {loop.display(chain)}")

                    # Save partial salvage
                    if (not chain or not payload) and salvaged:
                        res = exporter.save(salvaged["payload"], name, size=size, out_dir=part_dir, chain=salvaged["slots"])
                        res.update({
                            "status": "partial",
                            "partition": label,
                            "fs": fs,
                            "head_chain": salvaged["head_chain"],
                            "tail_chain": salvaged["tail_chain"],
                            "gap_slots": salvaged["gap_slots"],
                            "recovered_bytes": salvaged["recovered_bytes"],
                            "total_bytes": salvaged["total_bytes"],
                            "recovery_rate": salvaged["recovery_rate"],
                        })

                        for c in salvaged["head_chain"] + salvaged["tail_chain"]:
                            claimed[c] = owner

                        state.update(name, "partial", chain=salvaged["slots"])
                        partials.append(res)
                        proofs.append(proof.entry(disk, info, item, res, "salvage", status="partial", slots=salvaged["slots"], out_root=out_root))

                        pct = salvaged["recovery_rate"] * 100.0
                        log.info(f"[~] PARTIAL SALVAGE: {salvaged['recovered_bytes']}/{size} bytes - {pct:.1f}% - gaps={salvaged['gap_slots']}")
                        log.info(f"Saved -> {res['path']}")
                        report(img, reports, results, out_root=out_root, partials=partials)
                        continue

                    if not chain or not payload:
                        log.info("[!] FAILED: Unrecoverable!")
                        state.update(name, "failed", chain=[])
                        report(img, reports, results, out_root=out_root, partials=partials)
                        continue

                    # Validate and export file
                    ok, err, meta = validator.verify(payload, lang)
                    if not ok:
                        log.info(f"[!] FAILED: AST verification failed: {err}")
                        state.update(name, "failed", chain=chain)
                        report(img, reports, results, out_root=out_root, partials=partials)
                        continue

                    if meta["confidence"] > 0.0:
                        log.info(f"[+] Done. Verified: PASSED 100% - {lang} - {meta['oracle']} confidence={meta['confidence']:.2f}")
                    else:
                        log.info(f"[~] Done. Unverified raw binary - {lang} - {meta['oracle']} confidence=0.00")

                    res = exporter.save(payload, name, size=size, out_dir=rec_dir, chain=chain)
                    res["partition"] = label
                    res["fs"] = fs
                    res["verification"] = meta

                    for c in chain:
                        if isinstance(c, int):
                            claimed[c] = owner

                    state.update(name, "done", chain=chain)
                    preport["recovered_count"] += 1
                    results.append(res)
                    proofs.append(proof.entry(disk, info, item, res, method, status="complete", chain=chain, verification=meta, out_root=out_root))
                    recovered += 1

                    log.info(f"Saved -> {res['path']}")
                    log.info(f"SHA-256: {res['sha256']}")
                    report(img, reports, results, out_root=out_root, partials=partials)

                report(img, reports, results, out_root=out_root, partials=partials)

            proof_path = proof.write(img, proofs, out_root)
            log.info(f"[+] Proof certificate saved -> {proof_path}")
            log.info("=== MISSION COMPLETE ===")
            log.info(f"[+] Done. Files recovered: {recovered} / {deleted_total}")
            if partials:
                log.info(f"[~] Partial salvage: {len(partials)} files")
            log.info(f"[+] Summary: mode={mode} | recovered={recovered}/{deleted_total} | partial={len(partials)} | turns={llm_turns} | tokens={llm_tokens} | blocks={llm_blocks}")
    finally:
        prompt.SCHEMA = list(orig_schema)
        scorer.rank = orig_rank