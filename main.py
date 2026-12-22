import os
import re
import sys
import time
import json
import shutil
import importlib

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

reader = importlib.import_module("tools.disk-read")
searcher = importlib.import_module("tools.hex-search")
scorer = importlib.import_module("tools.hex-score")
validator = importlib.import_module("tools.file-valid")
inspector = importlib.import_module("tools.file-read")
exporter = importlib.import_module("tools.file-export")
detector = importlib.import_module("src.detect")
builder = importlib.import_module("src.build")
parser = importlib.import_module("src.parse")
anomaly = importlib.import_module("src.anomaly")
proof = importlib.import_module("src.proof")
router = importlib.import_module("file-systems.router")
fat_info = importlib.import_module("file-systems.fat.fat-info")
solver = importlib.import_module("tools.stream-solve")

from agent.llm import LLM
from agent import state, context, prompt
from utils.logger import setup

BANNER = """
╔══════════════════════════════════════════════════════════════════════════════════════╗
║   ▄         ██████         ▄   ████████╗██████╗  █████╗ ██╗   ██╗███╗   ███╗ █████╗  ║
║   ██▄▄      ██████       ▄██   ╚══██╔══╝██╔══██╗██╔══██╗██║   ██║████╗ ████║██╔══██╗ ║
║   █████▄    ██████    ▄█████      ██║   ██████╔╝███████║██║   ██║██╔████╔██║███████║ ║
║   ████████▄ ██████ ▄▄███████      ██║   ██╔══██╗██╔══██║██║   ██║██║╚██╔╝██║██╔══██║ ║
║    ▀▀█████████████████████▀       ██║   ██║  ██║██║  ██║╚██████╔╝██║ ╚═╝ ██║██║  ██║ ║
║       ▀████████████████▀          ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝ ║
║          ▀██████████▀▀                                                               ║
║          ▄██████████▄▄                 ████████╗███████╗ █████╗ ███╗   ███╗          ║
║       ▄████████████████▄               ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║          ║
║    ▄▄█████████████████████▄               ██║   █████╗  ███████║██╔████╔██║          ║
║   ████████▀ ██████ ▀▀███████              ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║          ║
║   █████▀    ██████    ▀█████              ██║   ███████╗██║  ██║██║ ╚═╝ ██║          ║
║   ██▀▀      ██████       ▀██              ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝          ║
║   ▀         ██████         ▀                                                         ║
╚══════════════════════════════════════════════════════════════════════════════════════╝
"""


def extract(disk, runs, spc, bps):
    # Read NTFS runs
    csize = spc * bps
    return b"".join(disk.read(lcn * csize, rlen * csize) for rlen, lcn in runs)


def display(chain):
    # Compact chain ranges
    if not chain:
        return "[]"
    if len(chain) <= 40:
        return str(chain)
    ranges = []
    start = prev = chain[0]
    for c in chain[1:]:
        if c == prev + 1:
            prev = c
        else:
            ranges.append([start, prev])
            start = prev = c

    ranges.append([start, prev])
    return json.dumps(ranges)


def decode(resp, chain):
    # Parse model response
    thought = ""
    tool = ""
    args = {}

    if isinstance(resp, list) and resp:
        first = resp[0]
        if hasattr(first, "function"):
            tool = getattr(first.function, "name", "")
            raw = getattr(first.function, "arguments", "{}")
        elif isinstance(first, dict) and "function" in first:
            tool = first["function"].get("name", "")
            raw = first["function"].get("arguments", "{}")
            thought = first.get("thought", "")
        else:
            raw = "{}"

        if isinstance(raw, str):
            try:
                args = json.loads(raw)
            except Exception:
                args = {}
        elif isinstance(raw, dict):
            args = raw

        return thought, tool, args, json.dumps({"thought": thought, "tool": tool, "args": args})

    if isinstance(resp, str):
        clean = resp.strip()
        if clean.startswith("```"):
            lines = clean.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].startswith("```"):
                lines = lines[:-1]
            clean = "\n".join(lines).strip()

        try:
            data = json.loads(clean)
            if isinstance(data, dict):
                thought = data.get("thought", "")
                tool = data.get("tool") or data.get("action") or ""
                args = data.get("args", {})
        except Exception:
            pass

        if not tool:
            match = re.search(r"Action:\s*([a-zA-Z_]+)\s*:\s*(\{.*\})", clean, re.DOTALL)
            if match:
                tool = match.group(1).strip()
                try:
                    args = json.loads(match.group(2).strip())
                except Exception:
                    pass

        if not tool and "{" in clean and "}" in clean:
            try:
                data = json.loads(clean[clean.find("{"):clean.rfind("}") + 1])
                if isinstance(data, dict):
                    thought = data.get("thought", "")
                    tool = data.get("tool") or data.get("action") or ""
                    args = data.get("args", {})
                    if not tool:
                        for key in ("disk_read", "hex_search", "hex_score", "file_valid", "file_export", "file_read"):
                            if key in data and isinstance(data[key], dict):
                                tool = key
                                args = data[key]
                                break

                    if not tool and "chain" in data:
                        tool = "file_valid"
                        args = data
            except Exception:
                pass

    if not tool:
        tool = "hex_search"
        args = {"cluster": chain[-1], "radius": 50}
        resp = json.dumps({"thought": "Scanning candidate clusters", "tool": tool, "args": args})

    return thought, tool, args, resp


def recover(disk, item, info, bot, log, locked=None, seed_chain=None):
    # Initialize recovery state
    csize = info["csize"]
    spc = info["spc"]
    bps = info["bps"]
    data_lba = info["data_lba"]
    size = item["size"]
    needed = (size + csize - 1) // csize
    start = item["cluster"]
    name = item["name"]
    lang = item.get("lang") or "raw"
    locked = locked or {}
    rejected = {}

    first = disk.cluster(start, data_lba, spc, bps)
    if not first or not any(first):
        log.info(f"Starting cluster {start} is zeroed out. Skipping.")
        return b"", []
    ok_h, err_h = validator.cluster_ok(first, lang, is_last=False)
    if not ok_h:
        log.info(f"Starting cluster {start} invalid: {err_h}. Skipping to salvage.")
        return b"", []
    ok_p, err_p = validator.partial(first, lang)
    if not ok_p:
        log.info(f"Starting cluster {start} header corrupted: {err_p}. Skipping to salvage.")
        return b"", []

    state.history = []
    chain = list(seed_chain) if (seed_chain and seed_chain[0] == start) else [start]
    lbl = f"{display(chain)} total={len(chain)}/{needed} tail={chain[-1]}" if len(chain) > 40 else str(chain)
    user = prompt.USER.format(name=name, lang=lang, size=size, needed=needed, chain=lbl, progress=len(chain), rejected="none")
    messages = context.build(user)

    step = 0
    limit = min(40, max(25, needed * 2))
    recent = []

    # Run ReAct loop
    while step < limit and len(chain) < needed:
        step += 1
        sys.stdout.flush()

        # Call LLM with retry
        resp = None
        for attempt in range(5):
            resp, token_in, token_out = bot.call(messages, tools=prompt.SCHEMA)
            state.token(token_in, token_out)
            if resp and not (isinstance(resp, str) and resp.startswith("[!]")):
                break

            if attempt < 4:
                wait = 4 * (2 ** attempt)
                log.info(f"LLM issue: {resp or 'Empty response'}. Retrying in {wait}s attempt {attempt + 1}/5...")
                time.sleep(wait)

        if not resp:
            log.info("Error: Empty response from LLM after 5 retries")
            break
        if isinstance(resp, str) and resp.startswith("[!]"):
            log.info(f"Error: {resp} after 5 retries")
            break

        thought, tool, args, resp = decode(resp, chain)
        action = f"{tool}:{json.dumps(args, sort_keys=True)}"
        recent.append(action)
        alert = ""
        if len(recent) >= 2 and recent[-1] == recent[-2]:
            alert = f"\nNotice: Repeated action {tool} detected. Inspect candidate clusters directly with disk_read or file_valid."

        if thought:
            log.info(f"Thought: {thought}")
        log.info(f"Action: {tool}: {json.dumps(args)}")

        # Execute selected tool
        blocked = False
        if tool in ("hex_search", "search_hex", "search"):
            exclude = set(locked) | rejected.get(chain[-1], set())
            obs = searcher.execute(disk, info, args, chain=chain, lang=lang, exclude=exclude) + alert
            if obs.startswith("No candidate clusters found") and len(chain) > 1:
                obs += f"\nAll candidates exhausted here. Backtrack to {display(chain[:-1])} with file_valid and try another branch."

        elif tool in ("hex_score", "scorer", "score"):
            exclude = set(locked) | rejected.get(chain[-1], set())
            obs = scorer.execute(disk, info, args, chain=chain, lang=lang, exclude=exclude) + alert

        elif tool in ("disk_read", "read_cluster", "read"):
            cid = args.get("cluster")
            if not isinstance(cid, int):
                try:
                    cid = int(cid)
                except Exception:
                    cid = None

            if isinstance(cid, int) and cid in locked and cid != start:
                obs = f"Cluster {cid} is locked by {locked[cid]}. Skip it."
            else:
                obs = reader.execute(disk, info, args, chain=chain)
                if isinstance(cid, int) and cid not in chain:
                    res = validator.execute(disk, info, {"chain": chain + [cid], "lang": lang}, needed=needed, locked=locked)
                    if " is VALID" in res and "INVALID" not in res:
                        obs += f"\nValidation check: cluster {cid} connects cleanly with chain {display(chain)}. To confirm, call file_valid with chain {display(chain + [cid])}."
                    else:
                        blocked = True
                        rejected.setdefault(chain[-1], set()).add(cid)
                        obs += f"\nValidation warning: cluster {cid} failed syntax verification: {res}"

        elif tool in ("file_valid", "validate_file", "validate"):
            tlang = args.get("lang") or lang
            obs = validator.execute(disk, info, args, default_lang=tlang, target_size=size, needed=needed, fallback=chain, locked=locked)
            if " is VALID" in obs and "INVALID" not in obs:
                cand = validator.parse(args, fallback=chain)
                if isinstance(cand, list) and cand and (not chain or cand[0] == chain[0]):
                    if len(cand) > len(chain):
                        chain = list(cand)
                        lang = tlang
                        label = f"{display(chain)} total={len(chain)}/{needed}" if len(chain) > 40 else str(chain)
                        log.info(f"Observation: Cluster confirmed, chain updated -> {label}")
                    elif len(cand) < len(chain):
                        prev_len = len(chain)
                        if cand == chain[:len(cand)]:
                            rejected.setdefault(cand[-1], set()).add(chain[len(cand)])
                        chain = list(cand)
                        lang = tlang
                        label = f"{display(chain)} total={len(chain)}/{needed}" if len(chain) > 40 else str(chain)
                        log.info(f"Observation: Chain backtracked from {prev_len} clusters to {label}")
                        obs += f"\nBacktrack confirmed: chain restored to {label}. Continue searching from this checkpoint."
            else:
                if not obs.startswith("Error:"):
                    blocked = True
                cand = validator.parse(args, fallback=chain)
                if not obs.startswith("Error:") and len(cand) > len(chain) and cand[:len(chain)] == chain:
                    bad_c = cand[len(chain)]
                    if bad_c not in locked:
                        rejected.setdefault(chain[-1], set()).add(bad_c)

                label = f"{display(chain)} total={len(chain)}/{needed}" if len(chain) > 40 else str(chain)
                log.info(f"Observation: Cluster rejected or invalid. Current chain remains: {label}")
                if obs.startswith("Error:"):
                    obs += f"\nParameter error. Current chain remains {label}. Call file_valid with 'chain': [...]"
                else:
                    obs += f"\nCandidate cluster rejected. Chain remains {label}. Please inspect other clusters."

        elif tool in ("file_read", "read_file"):
            tlang = args.get("lang") or lang
            obs = inspector.execute(disk, info, args, target_size=size, fallback=chain, lang=tlang)

        elif tool in ("file_export", "export_file", "export", "save"):
            cand = validator.parse(args, fallback=chain)
            elang = args.get("lang") or lang
            hit = next((c for c in cand[1:] if c in locked), None)
            if hit is not None:
                obs = f"Validation failed for export: cluster {hit} is locked by {locked[hit]}."
                log.info(f"Observation: {obs}")
            else:
                payload = b"".join(disk.cluster(c, data_lba, spc, bps) for c in cand)[:size]
                ok, err = validator.validate(payload, elang)
                if ok and len(cand) == needed:
                    chain = list(cand)
                    lang = elang
                    label = f"{display(chain)} total={len(chain)}/{needed}" if len(chain) > 40 else str(chain)
                    log.info(f"Observation: Chain {label} verified 100% for export.")
                    return payload, chain

                arg_lbl = f"{display(cand)} total={len(cand)}/{needed}" if len(cand) > 40 else str(cand)
                cur_lbl = f"{display(chain)} total={len(chain)}/{needed}" if len(chain) > 40 else str(chain)
                blocked = True
                obs = f"Validation failed for export: {err}. Submitted chain {arg_lbl} is invalid. Current valid chain remains {cur_lbl}. Backtrack to remove invalid clusters and continue searching."
                log.info(f"Observation: {obs}")

        else:
            obs = f"Unknown tool: {tool}. Available tools: hex_search, disk_read, file_valid, file_export."

        if alert and alert not in obs:
            obs += alert

        # Slide context window
        state.record(step, tool, args, obs[:150], blocked=blocked)
        log.info(f"Observation: {obs}")

        label = f"{display(chain)} total={len(chain)}/{needed} tail={chain[-1]}" if len(chain) > 40 else str(chain)
        rej_list = sorted(rejected.get(chain[-1], ()))
        rej_label = display(rej_list) if rej_list else "none"
        next_user = prompt.USER.format(name=name, lang=lang, size=size, needed=needed, chain=label, progress=len(chain), rejected=rej_label)
        short_obs = obs if len(obs) < 2500 else obs[:2500] + "\n...[truncated observation]"
        combined = f"{next_user}\n\nObservation from {tool}:\n{short_obs}\n\nObserve the tool result and decide on the next action."

        messages.append({"role": "assistant", "content": resp})
        messages.append({"role": "user", "content": combined})
        messages = context.window(messages, turns=6)

        # Verify complete chain
        if len(chain) == needed:
            payload = b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain)[:size]
            ok, err = validator.validate(payload, lang)
            if ok:
                return payload, chain
            bad = chain.pop()
            label = f"[{chain[0]}..{chain[-1]}]" if len(chain) > 40 else str(chain)
            log.info(f"Validation failed for complete chain with cluster {bad}: {err}. Rolling back to chain {label}.")

    payload = b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain)[:size]
    ok, _ = validator.validate(payload, lang)
    if ok and len(chain) == needed:
        return payload, chain
    return b"", []


def env():
    # Load .env variables
    if os.path.exists(".env"):
        with open(".env", "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    os.environ.setdefault(key.strip(), val.strip())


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


def run(img):
    # Initialize environment and output
    try:
        sys.stdout.write("\033(B\033)B\017\033[0m")
        sys.stdout.flush()
    except Exception:
        pass

    env()

    stem = os.path.splitext(os.path.basename(img))[0] or "default"
    out_root = os.path.join("outputs", stem)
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
    for line in BANNER.strip().splitlines():
        log.info(line)

    # Scan disk partitions
    with reader.Disk(img) as disk:
        parts = parser.scan(disk)
        log.info(f"Image: {img}")
        log.info(f"Output directory: {out_root}")
        if len(parts) > 1 or parts[0].get("scheme") in ("MBR", "GPT", "GPT_BACKUP", "RECOVERED"):
            log.info(f"Partition table: {parts[0].get('scheme')} - {len(parts)} partition")
            for i, p in enumerate(parts):
                prefix = "└──" if i == len(parts) - 1 else "├──"
                label = p.get("name") or f"Partition {p['index']}"
                log.info(f"{prefix} {label}: {p.get('fs', 'UNKNOWN')} at LBA {p['start_lba']}")

        recovered = 0
        deleted_total = 0
        results = []
        partials = []
        proofs = []
        reports = []

        # Process each partition
        for part in parts:
            disk.partition(part["start_lba"])
            info = detector.detect(disk, sectors=part.get("sectors"))
            fs = info.get("fs", "UNKNOWN")
            label = part.get("name") or f"partition {part['index']}"

            if len(parts) > 1 or part.get("scheme") in ("MBR", "GPT", "GPT_BACKUP", "RECOVERED"):
                log.info(f"=== Processing {label} [{fs}] at LBA {part['start_lba']} ===")
            else:
                log.info(f"File system: {fs}")

            if info.get("recovered"):
                log.info(f"[+] Volume metadata recovered via {info['recovered']}")

            state.init(image=img, fs=fs)
            items = router.scan(disk, info)
            log.info(f"Directory: {len(items)}")

            issues = anomaly.detect(disk, info, items)
            if issues:
                log.info(f"[!] FS anomalies detected: {len(issues)}")
                for iss in issues:
                    log.info(f"    - [{iss['severity'].upper()}] {iss['type']} {iss['target']}: {iss['detail']}")

            visible = [it for it in items if not it["name"].startswith("$")]
            for line in builder.render(builder.tree(visible)):
                log.info(line)

            targets = [it for it in items if it.get("deleted") and not it.get("is_dir")]
            deleted_total += len(targets)

            # Run joint FAT solver
            claimed = {}
            joint_res = {}

            if fs.startswith("FAT"):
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

                if multi:
                    t0 = time.monotonic()
                    joint_res = solver.joint(disk, info, multi, active_locked)
                    solved_cnt = sum(1 for _, _, st in joint_res.values() if st in ("ok", "joint"))
                    if solved_cnt:
                        log.info(f"[+] Joint solver resolved {solved_cnt}/{len(multi)} files - {time.monotonic() - t0:.2f}s")

            bot = LLM()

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
                    payload = extract(disk, item["runs"], info["spc"], info["bps"])[:size]
                    chain = [c for rlen, lcn in item["runs"] for c in range(lcn, lcn + rlen)]
                    method = "ntfs-runs"
                    log.info("Method: NTFS multi clusters")

                elif fs.startswith("FAT") and size <= info["csize"]:
                    cid = item.get("cluster", 0)
                    if cid in claimed and claimed[cid] != owner:
                        log.info(f"[!] Cross-linked cluster {cid} owned by {claimed[cid]} - skipping")
                    else:
                        payload = disk.cluster(cid, info["data_lba"], info["spc"], info["bps"])[:size]
                        chain = [cid]
                        method = "fat-single"
                        log.info("Method: FAT single cluster")

                elif fs.startswith("FAT") and size > info["csize"]:
                    j_payload, j_chain, j_status = joint_res.get(owner, (b"", [], "miss"))
                    sc = item.get("cluster", 0)

                    if j_status in ("ok", "joint") and j_payload:
                        payload, chain = j_payload, j_chain
                        method = "joint" if j_status == "joint" else "solver"
                        tag = "FAT joint conflict-aware solver" if j_status == "joint" else "FAT ML-guided solver"
                        log.info(f"Method: {tag} - {solver.runs(chain)} runs")

                    elif sc in claimed and claimed[sc] != owner:
                        locked = {c: o for c, o in claimed.items() if o != owner}
                        log.info(f"[!] Cross-linked start cluster {sc} owned by {claimed[sc]} - skipping to salvage")
                        salvaged = solver.salvage(disk, info, item, locked=locked)

                    else:
                        locked = {c: o for c, o in claimed.items() if o != owner}
                        seed = j_chain if j_chain and len(j_chain) > 1 else None
                        method = "llm"
                        log.info("Method: FAT multi clusters")
                        payload, chain = recover(disk, item, info, bot, log, locked=locked, seed_chain=seed)
                        if not chain or not payload:
                            salvaged = solver.salvage(disk, info, item, locked=locked)

                    if chain:
                        log.info(f"Final chain: {display(chain)}")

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


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python main.py <disk_image>")
        sys.exit(1)
    run(sys.argv[1])
