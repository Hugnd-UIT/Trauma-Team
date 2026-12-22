import io
import time
import importlib

validator = importlib.import_module("tools.file-valid")
scorer = importlib.import_module("tools.hex-score")

JPG_LANGS = {"jpg", "jpeg"}
STRICT_SOLVE = validator.BINARY_LANGS | validator.CODE_LANGS | {"txt"}


def _read(disk, info, chain, size):
    # Read cluster chain
    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    return b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain)[:size]


def _check(disk, info, chain, size, needed, kind):
    # Validate chain state
    payload = _read(disk, info, chain, size)
    if len(chain) == needed:
        ok, err = validator.validate(payload, kind)
        return ok, payload if ok else b"", err
    ok, err = validator.partial(payload, kind)
    return ok, b"", err


def _run(disk, info, start_c, max_len, needed, cur_len, kind, locked, used):
    # Collect contiguous clusters
    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    total_c = (disk.size() - data_lba * bps) // (spc * bps) + 2

    run = []
    cid = start_c
    while len(run) < max_len and cid < total_c:
        if cid in locked or cid in used:
            break
        raw = disk.cluster(cid, data_lba, spc, bps)
        is_last = (cur_len + len(run) + 1 == needed)
        if not validator.cluster_ok(raw, kind, is_last=is_last)[0]:
            break
        run.append(cid)
        cid += 1

    return run


def extend(disk, info, chain, size, needed, kind, locked):
    # Extend contiguous run
    rem = needed - len(chain)
    if rem <= 0:
        return list(chain)

    used = set(chain)
    run = _run(disk, info, chain[-1] + 1, rem, needed, len(chain), kind, locked, used)
    if not run:
        return list(chain)

    ok, _, _ = _check(disk, info, chain + run, size, needed, kind)
    if ok:
        return list(chain) + run
    if len(run) == 1:
        return list(chain)

    hi, lo = 1, 0
    while hi < len(run):
        ok, _, _ = _check(disk, info, chain + run[:hi], size, needed, kind)
        if ok:
            lo = hi
            hi = min(hi * 2, len(run))
        else:
            break

    left, right, best = lo + 1, hi - 1, lo
    while left <= right:
        mid = (left + right) // 2
        ok, _, _ = _check(disk, info, chain + run[:mid], size, needed, kind)
        if ok:
            best = mid
            left = mid + 1
        else:
            right = mid - 1

    return list(chain) + run[:best]


def _priority(raw, cid, tail, kind, is_last):
    # Structural marker priority
    dist = abs(cid - tail)
    forward = 0 if cid > tail else 1
    marker = 1

    if kind in validator.ZIP_LANGS:
        has_eocd = b"PK\x05\x06" in raw
        has_pk = b"PK\x03\x04" in raw or b"PK\x01\x02" in raw
        marker = (0 if has_eocd else 2) if is_last else (2 if has_eocd else (0 if has_pk else 1))
    elif kind in JPG_LANGS:
        has_eoi = b"\xFF\xD9" in raw
        marker = (0 if has_eoi else 2) if is_last else (2 if has_eoi else 0)
    elif kind == "png":
        has_iend = b"IEND" in raw
        marker = (0 if has_iend else 2) if is_last else (2 if has_iend else 0)
    elif kind == "pdf":
        has_eof = b"%%EOF" in raw
        marker = (0 if has_eof else 2) if is_last else (2 if has_eof else 0)
    elif kind in validator.CODE_LANGS or kind == "txt":
        has_pad = raw.endswith(b"\x00" * 16)
        marker = (0 if has_pad else 1) if is_last else (2 if has_pad else 0)

    return (marker, forward, dist)


def _candidates(disk, info, chain, size, needed, kind, locked, radius, with_scores=False):
    # Rank next candidates
    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    total_c = (disk.size() - data_lba * bps) // (spc * bps) + 2
    tail = chain[-1]
    is_last = (len(chain) + 1 == needed)
    blocked = set(chain) | set(locked)

    max_d = max(total_c - tail, tail - 1) if radius is None else radius + 1
    order = []
    for d in range(1, max_d):
        if tail + d < total_c:
            order.append(tail + d)
        if tail - d >= 2:
            order.append(tail - d)

    prelim = []
    for cid in order:
        if cid in blocked:
            continue
        raw = disk.cluster(cid, data_lba, spc, bps)
        if not validator.cluster_ok(raw, kind, is_last=is_last)[0]:
            continue
        prelim.append((_priority(raw, cid, tail, kind, is_last), cid, raw))
        if len(prelim) >= 96:
            break

    prelim.sort(key=lambda x: x[0])

    # Score with ML
    top = prelim[:32]
    scores = {}
    if len(top) >= 1:
        tail_raw = b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain[-3:])
        scores = {r["cluster"]: r["score"] for r in scorer.rank(tail_raw, [(cid, raw) for _, cid, raw in top], kind)}
        if len(top) > 1:
            top.sort(key=lambda x: (x[0][0], -scores.get(x[1], 0.0), x[0][1], x[0][2]))

    prefix = _read(disk, info, chain, size)
    valid = []
    for _, cid, raw in top:
        cand_payload = (prefix + raw)[:size] if is_last else (prefix + raw)
        if is_last:
            ok, _ = validator.validate(cand_payload, kind)
        else:
            ok, _ = validator.partial(cand_payload, kind)

        if ok:
            valid.append((cid, scores.get(cid, 0.5)) if with_scores else cid)
            if len(valid) >= (8 if len(chain) < 64 else 4):
                break

    return valid


def smooth(raw):
    # JPEG row smoothness
    from PIL import Image
    im = Image.open(io.BytesIO(raw)).convert("RGB")
    w, h = im.size
    if w < 1 or h < 2:
        return (0.0, 0.0)

    data = im.tobytes()
    stride = w * 3
    diffs = []
    for y in range(1, h):
        p0 = (y - 1) * stride
        p1 = y * stride
        r = sum(abs(a - b) for a, b in zip(data[p0:p1:3], data[p1:p1 + stride:3]))
        g = sum(abs(a - b) for a, b in zip(data[p0 + 1:p1:3], data[p1 + 1:p1 + stride:3]))
        b = sum(abs(a - b) for a, b in zip(data[p0 + 2:p1:3], data[p1 + 2:p1 + stride:3]))
        diffs.append((r + g + b) / w)

    return (sum(diffs) / len(diffs), max(diffs))


def quality(disk, info, chain, kind):
    # Mean ML continuity
    if len(chain) < 2:
        return 1.0

    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    jumps = [i for i in range(len(chain) - 1) if chain[i + 1] != chain[i] + 1]
    cont = [i for i in range(len(chain) - 1) if chain[i + 1] == chain[i] + 1]
    idxs = jumps + cont[:8]
    if not idxs:
        return 1.0

    vals = []
    for i in idxs:
        win = b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain[max(0, i - 2):i + 1])
        nxt = disk.cluster(chain[i + 1], data_lba, spc, bps)
        vals.append(scorer.score(win, nxt, kind))

    return float(sum(vals) / len(vals))


def _dfs(disk, info, start, size, needed, kind, locked, use_runs, max_nodes, deadline, max_sols=1, pick_smooth=False):
    # DFS chain search
    stack = [([start], False)]
    best = [start]
    nodes = 0
    seen_dead = set()
    seen_sols = set()
    had_branch = False
    sols = []
    sol_deadline = deadline

    while stack and nodes < max_nodes and time.monotonic() < sol_deadline:
        cur, already_extended = stack.pop()
        if use_runs and not already_extended:
            cur = extend(disk, info, cur, size, needed, kind, locked)
        if len(cur) > len(best):
            best = list(cur)

        if len(cur) == needed:
            tcur = tuple(cur)
            if tcur in seen_sols:
                continue
            ok, payload, _ = _check(disk, info, cur, size, needed, kind)
            if ok:
                seen_sols.add(tcur)
                if max_sols == 1 and (not pick_smooth or not had_branch):
                    return [(quality(disk, info, cur, kind), payload, list(cur))], best
                q = quality(disk, info, cur, kind)
                if pick_smooth:
                    try:
                        sm = smooth(payload)
                        rank_key = (-sm[0], -sm[1], q)
                    except Exception:
                        rank_key = (-1e9, -1e9, q)
                else:
                    rank_key = (q, -runs(cur))

                sols.append((rank_key, q, payload, list(cur)))
                if len(sols) == 1:
                    sol_deadline = min(deadline, time.monotonic() + (8.0 if pick_smooth else 3.0))
                if len(sols) >= max(max_sols, 8 if pick_smooth else max_sols):
                    break

            continue

        key = tuple(cur)
        if key in seen_dead:
            continue

        nodes += 1
        cands = []
        for rad in (64, 256, None):
            cands = _candidates(disk, info, cur, size, needed, kind, locked, radius=rad)
            if cands:
                break

        if not cands:
            seen_dead.add(key)
            continue
        if len(cands) > 1:
            had_branch = True

        for cid in reversed(cands):
            stack.append((cur + [cid], False))

    if sols:
        sols.sort(key=lambda s: s[0], reverse=True)
        return [(s[1], s[2], s[3]) for s in sols[:max_sols]], best

    return [], best


def _beam(disk, info, start, size, needed, kind, locked, deadline, max_sols=4, width=8):
    # Beam chain search
    beams = [(0.0, [start])]
    best = [start]
    sols = []
    seen_sols = set()

    while beams and time.monotonic() < deadline:
        nxt = {}
        for score_acc, ch in beams:
            if len(ch) > len(best):
                best = list(ch)

            if len(ch) == needed:
                tch = tuple(ch)
                if tch not in seen_sols:
                    ok, payload, _ = _check(disk, info, ch, size, needed, kind)
                    if ok:
                        seen_sols.add(tch)
                        sols.append((score_acc / max(1, needed - 1), payload, list(ch)))

                continue

            cands = []
            for rad in (64, 256, None):
                cands = _candidates(disk, info, ch, size, needed, kind, locked, radius=rad, with_scores=True)
                if cands:
                    break

            for cid, s in cands[:6]:
                pen = (0.03 if cid != ch[-1] + 1 else 0.0) + (0.02 if cid < ch[-1] else 0.0)
                nch = ch + [cid]
                key = tuple(nch)
                nsc = score_acc + s - pen
                if key not in nxt or nsc > nxt[key][0]:
                    nxt[key] = (nsc, nch)

        if not nxt:
            break
        beams = sorted(nxt.values(), key=lambda x: x[0], reverse=True)[:max(width, max_sols * 2)]

    if sols:
        sols.sort(key=lambda s: (round(s[0], 4), -runs(s[2])), reverse=True)
        return sols[:max_sols], best

    return [], best


def solutions(disk, info, item, locked=None, max_sols=4, max_nodes=250, max_seconds=12.0):
    # Find top chains
    size = item.get("size", 0)
    csize = info["csize"]
    needed = (size + csize - 1) // csize
    start = item.get("cluster", 0)
    kind = (item.get("lang") or "txt").lower().lstrip(".")
    locked = locked or {}

    if start < 2 or needed <= 0 or kind not in STRICT_SOLVE:
        return [], [start] if start >= 2 else []

    first = disk.cluster(start, info["data_lba"], info["spc"], info["bps"])
    if not validator.cluster_ok(first, kind, is_last=(needed == 1))[0]:
        return [], [start]

    deadline = time.monotonic() + max_seconds
    is_jpg = kind in JPG_LANGS

    # Check contiguous run
    cont_sol = None
    cont = extend(disk, info, [start], size, needed, kind, locked)
    if len(cont) == needed:
        ok_c, pay_c, _ = _check(disk, info, cont, size, needed, kind)
        if ok_c:
            q_c = quality(disk, info, cont, kind)
            if kind in validator.BINARY_LANGS or q_c >= 0.45:
                if max_sols == 1:
                    return [(q_c, pay_c, cont)], cont
                cont_sol = (q_c + 0.15, pay_c, cont)

    # Beam search text
    if (kind in validator.CODE_LANGS or kind == "txt") and needed <= 32:
        sols, best = _beam(disk, info, start, size, needed, kind, locked, deadline, max_sols=max_sols)
        if cont_sol is not None:
            sols = [cont_sol] + [s for s in sols if s[2] != cont_sol[2]]
            return sols[:max_sols], cont_sol[2]
        if sols:
            return sols, best

    # Branch small files
    if needed <= 24 and (is_jpg or max_sols > 1):
        sols, best = _dfs(disk, info, start, size, needed, kind, locked, False, max_nodes * 2, deadline, max_sols=max_sols, pick_smooth=is_jpg)
        if cont_sol is not None:
            sols = [cont_sol] + [s for s in sols if s[2] != cont_sol[2]]
            return sols[:max_sols], cont_sol[2]
        if sols:
            return sols, best

    if cont_sol is not None:
        return [cont_sol], cont_sol[2]

    sols, best = _dfs(disk, info, start, size, needed, kind, locked, True, max_nodes, deadline, max_sols=max_sols, pick_smooth=is_jpg)
    if sols:
        return sols, best

    if needed <= 64 and time.monotonic() < deadline:
        sols2, best2 = _dfs(disk, info, start, size, needed, kind, locked, False, max_nodes * 2, deadline, max_sols=max_sols, pick_smooth=is_jpg)
        if sols2:
            return sols2, best2
        if len(best2) > len(best):
            best = best2

    return [], best


def solve(disk, info, item, locked=None, max_nodes=250, max_seconds=25.0):
    # Solve single file
    size = item.get("size", 0)
    csize = info["csize"]
    needed = (size + csize - 1) // csize
    start = item.get("cluster", 0)
    kind = (item.get("lang") or "txt").lower().lstrip(".")
    locked = locked or {}

    if start < 2 or needed <= 0:
        return b"", [], "skip"

    first = disk.cluster(start, info["data_lba"], info["spc"], info["bps"])
    if not validator.cluster_ok(first, kind, is_last=(needed == 1))[0]:
        return b"", [], "skip"

    if kind not in STRICT_SOLVE:
        return b"", extend(disk, info, [start], size, needed, kind, locked), "unsupported"

    sols, best = solutions(disk, info, item, locked=locked, max_sols=1, max_nodes=max_nodes, max_seconds=max_seconds)
    if sols:
        _, payload, chain = sols[0]
        return payload, chain, "ok"

    return b"", best, "incomplete"


def joint(disk, info, targets, active_locked, max_sols=4):
    # Resolve cluster conflicts
    base_locked = dict(active_locked or {})
    for it in targets:
        sc = it.get("cluster", 0)
        owner = it.get("path") or it["name"]
        if sc >= 2:
            base_locked.setdefault(sc, owner)

    cands = {}
    seeds = {}
    for it in targets:
        owner = it.get("path") or it["name"]
        sc = it.get("cluster", 0)
        locked_i = {c: o for c, o in base_locked.items() if o != owner and c != sc}
        sols, best = solutions(disk, info, it, locked=locked_i, max_sols=max_sols)
        if sols:
            cands[owner] = sols
        elif best and len(best) > 1:
            seeds[owner] = best

    if not cands:
        return {o: (b"", ch, "incomplete") for o, ch in seeds.items()}

    # Assign by MRV
    order = sorted(cands.keys(), key=lambda o: (len(cands[o]), -len(cands[o][0][2])))
    best_pick = {}
    best_obj = (-1, -1.0)
    steps = [0]

    def assign(idx, used, cur_pick, cnt, total_q):
        nonlocal best_obj, best_pick
        rem = len(order) - idx
        if cnt + rem < best_obj[0] or steps[0] > 4000:
            return

        if idx == len(order):
            obj = (cnt, total_q)
            if obj > best_obj:
                best_obj = obj
                best_pick = dict(cur_pick)

            return

        steps[0] += 1
        owner = order[idx]
        tried = False
        for r_idx, (q, payload, chain) in enumerate(cands[owner]):
            cset = set(chain)
            if used.isdisjoint(cset):
                tried = True
                cur_pick[owner] = (r_idx, q, payload, chain)
                assign(idx + 1, used | cset, cur_pick, cnt + 1, total_q + q)
                del cur_pick[owner]

        if not tried or cnt + rem - 1 >= best_obj[0]:
            assign(idx + 1, used, cur_pick, cnt, total_q)

    assign(0, set(), {}, 0, 0.0)

    out = {}
    for owner, (r_idx, _, payload, chain) in best_pick.items():
        status = "joint" if r_idx > 0 else "ok"
        out[owner] = (payload, chain, status)
    for owner, ch in seeds.items():
        if owner not in out:
            out[owner] = (b"", ch, "incomplete")

    return out


def _anchor(disk, info, start, needed, size, kind, head, locked):
    # Locate tail cluster
    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    csize = info["csize"]
    total_c = (disk.size() - data_lba * bps) // (spc * bps) + 2
    rem = size % csize
    blocked = set(head) | set(locked)

    est_end = (head[-1] + (needed - len(head))) if head else (start + needed - 1)
    est_end = max(2, min(total_c - 1, est_end))

    order = [est_end]
    max_d = min(256, max(total_c - est_end, est_end - 1))
    for d in range(1, max_d):
        if est_end + d < total_c:
            order.append(est_end + d)
        if est_end - d >= 2:
            order.append(est_end - d)

    is_bin = kind in validator.BINARY_LANGS
    cands = []
    for cid in order:
        if cid in blocked:
            continue
        raw = disk.cluster(cid, data_lba, spc, bps)
        if not validator.cluster_ok(raw, kind, is_last=True)[0]:
            continue

        prio = 2
        if kind in validator.ZIP_LANGS and b"PK\x05\x06" in raw:
            prio = 0
        elif kind in JPG_LANGS and b"\xFF\xD9" in raw:
            prio = 0
        elif kind == "png" and b"IEND" in raw:
            prio = 0
        elif kind == "pdf" and b"%%EOF" in raw:
            prio = 0
        elif not is_bin:
            body = raw[:rem] if rem else raw
            if rem and raw[rem:] == b"\x00" * (csize - rem) and any(body):
                prio = 0
            elif any(body):
                prio = 1

        if is_bin and prio != 0:
            continue
        if not head and (prio != 0 or abs(cid - est_end) > 32):
            continue
        cands.append((prio, abs(cid - est_end), cid, raw))
        if len(cands) >= 32:
            break

    if not cands:
        return None

    scores = {}
    if head:
        ref = b"".join(disk.cluster(c, data_lba, spc, bps) for c in head[-3:])
        scores = {r["cluster"]: r["score"] for r in scorer.rank(ref, [(cid, raw) for _, _, cid, raw in cands], kind)}

    cands.sort(key=lambda x: (x[0], -(round(scores.get(x[2], 0.0), 2) if head else 0.0), x[1]))
    prio, dist, cid, _ = cands[0]
    ml = scores.get(cid, 0.0)
    if prio == 0:
        if not is_bin and head and ml < 0.25 and dist > 4:
            return None
        return cid

    if head and ml >= 0.45:
        return cid

    return None


def salvage(disk, info, item, locked=None):
    # Bidirectional partial salvage
    size = item.get("size", 0)
    csize = info["csize"]
    needed = (size + csize - 1) // csize
    start = item.get("cluster", 0)
    kind = (item.get("lang") or "txt").lower().lstrip(".")
    locked = locked or {}

    if start < 2 or needed < 2 or kind not in STRICT_SOLVE:
        return None

    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    total_c = (disk.size() - data_lba * bps) // (spc * bps) + 2
    is_bin = kind in validator.BINARY_LANGS
    fwd_th = 0.25
    bwd_th = 0.50 if kind in (JPG_LANGS | validator.ZIP_LANGS | {"png"}) else (0.30 if is_bin else 0.25)
    start_sigs = (b"\xFF\xD8\xFF", b"\x89PNG\r\n\x1a\n", b"%PDF-", b"\xD0\xCF\x11\xE0")

    # Walk forward prefix
    head = []
    first = disk.cluster(start, data_lba, spc, bps)
    if start not in locked and validator.cluster_ok(first, kind, is_last=False)[0]:
        head = [start]
        while len(head) < needed - 1:
            nxt = head[-1] + 1
            if nxt >= total_c or nxt in locked or nxt in head:
                break
            raw = disk.cluster(nxt, data_lba, spc, bps)
            if not validator.cluster_ok(raw, kind, is_last=False)[0]:
                break
            prefix = _read(disk, info, head, size)
            if not validator.partial(prefix + raw, kind)[0]:
                break

            if not is_bin:
                win = b"".join(disk.cluster(c, data_lba, spc, bps) for c in head[-3:])
                if scorer.score(win, raw, kind) < fwd_th:
                    break

            head.append(nxt)

    # Walk backward suffix
    tail = []
    max_tail = needed - len(head) - 1
    if max_tail >= 1:
        anchor = _anchor(disk, info, start, needed, size, kind, head, locked)
        if anchor is not None:
            tail = [anchor]
            while len(tail) < max_tail:
                prv = tail[0] - 1
                if prv < 2 or prv in locked or prv in head or prv in tail:
                    break
                raw = disk.cluster(prv, data_lba, spc, bps)
                if not validator.cluster_ok(raw, kind, is_last=False)[0]:
                    break
                if is_bin and any(raw.startswith(sig) for sig in start_sigs):
                    break
                if not is_bin and not validator.txt(raw, complete=False)[0]:
                    break
                cur_win = b"".join(disk.cluster(c, data_lba, spc, bps) for c in tail[:3])
                if scorer.score(raw, cur_win, kind) < bwd_th:
                    break
                tail.insert(0, prv)

    if not head and not tail:
        return None

    # Assemble salvage payload
    gap_cnt = needed - len(head) - len(tail)
    slots = list(head) + [None] * gap_cnt + list(tail)
    gap_slots = [i for i, c in enumerate(slots) if c is None]

    parts = []
    rec_bytes = 0
    for i, cid in enumerate(slots):
        slot_len = min(csize, size - i * csize)
        if cid is not None:
            parts.append(disk.cluster(cid, data_lba, spc, bps))
            rec_bytes += slot_len
        else:
            parts.append(b"\x00" * csize)

    if rec_bytes <= 0:
        return None

    return {
        "payload": b"".join(parts)[:size],
        "slots": slots,
        "head_chain": head,
        "tail_chain": tail,
        "gap_slots": gap_slots,
        "recovered_bytes": rec_bytes,
        "total_bytes": size,
        "recovery_rate": round(rec_bytes / size, 4),
    }


def runs(chain):
    # Count contiguous runs
    if not chain:
        return 0
    count = 1
    for i in range(1, len(chain)):
        if chain[i] != chain[i - 1] + 1:
            count += 1

    return count
