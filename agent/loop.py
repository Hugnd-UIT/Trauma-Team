import re
import sys
import time
import json
import importlib

from agent import state, context, prompt

reader = importlib.import_module("tools.disk-read")
searcher = importlib.import_module("tools.hex-search")
scorer = importlib.import_module("tools.hex-score")
validator = importlib.import_module("tools.file-valid")
inspector = importlib.import_module("tools.file-read")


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