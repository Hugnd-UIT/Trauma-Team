import io
import time
import importlib

validator = importlib.import_module("tools.file-valid")

ZIP_LANGS = {"zip", "docx", "xlsx", "pptx"}
JPG_LANGS = {"jpg", "jpeg"}
STRICT_SOLVE = ZIP_LANGS | JPG_LANGS | {"png", "pdf", "ole", "doc", "xls", "ppt"}


def cluster_ok(raw, kind, is_last=False):
    # Per-cluster structural filter matching file-valid invariants
    if not raw:
        return False
    body = raw.rstrip(b"\x00")
    if not is_last and len(body) < 64:
        return False

    if kind in validator.BINARY_LANGS or kind in ("doc", "xls", "ppt"):
        if not is_last and len(body) < len(raw) - 512:
            return False
        if len(body) >= 64:
            has_bin = any(b > 126 or (b < 32 and b not in (9, 10, 13)) for b in body)
            has_sig = any(sig in raw for sig in validator.FOREIGN_SIGS)
            if not has_bin and not has_sig:
                return False
        return True

    if kind in ("txt", "") or kind in validator.CODE_LANGS:
        if not is_last and b"\x00" in raw:
            return False
        if any(sig in body for sig in validator.FOREIGN_SIGS):
            return False
        if kind in ("txt", ""):
            if any(b < 32 and b not in (9, 10, 13) for b in body):
                return False
    return True


def _read_chain(disk, info, chain, size):
    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    return b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain)[:size]


def _check_chain(disk, info, chain, size, needed, kind):
    payload = _read_chain(disk, info, chain, size)
    if len(chain) == needed:
        ok, err = validator.validate(payload, kind)
        return ok, payload if ok else b"", err
    ok, err = validator.partial(payload, kind)
    return ok, b"", err


def _collect_run(disk, info, start_c, max_len, needed, cur_len, kind, locked, used):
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
        if not cluster_ok(raw, kind, is_last=is_last):
            break
        run.append(cid)
        cid += 1
    return run


def extend_run(disk, info, chain, size, needed, kind, locked):
    # Exponential probe + binary search to swallow a contiguous valid run in O(log N) checks
    rem = needed - len(chain)
    if rem <= 0:
        return list(chain)
    used = set(chain)
    run = _collect_run(disk, info, chain[-1] + 1, rem, needed, len(chain), kind, locked, used)
    if not run:
        return list(chain)

    # Fast check: does the entire collected run pass?
    ok, _, _ = _check_chain(disk, info, chain + run, size, needed, kind)
    if ok:
        return list(chain) + run

    if len(run) == 1:
        return list(chain)

    # Exponential search for upper failing boundary
    hi = 1
    lo = 0
    while hi < len(run):
        ok, _, _ = _check_chain(disk, info, chain + run[:hi], size, needed, kind)
        if ok:
            lo = hi
            hi = min(hi * 2, len(run))
        else:
            break
    # Binary search in (lo, hi) for exact last valid length
    left, right = lo + 1, hi - 1
    best = lo
    while left <= right:
        mid = (left + right) // 2
        ok, _, _ = _check_chain(disk, info, chain + run[:mid], size, needed, kind)
        if ok:
            best = mid
            left = mid + 1
        else:
            right = mid - 1
    return list(chain) + run[:best]


def _score_candidate(raw, cid, tail, kind, is_last):
    # Lower score = tried first; purely structural signals, no hardcoded offsets
    dist = abs(cid - tail)
    forward = 0 if cid > tail else 1
    marker = 1
    if kind in ZIP_LANGS:
        has_eocd = b"PK\x05\x06" in raw
        has_pk = b"PK\x03\x04" in raw or b"PK\x01\x02" in raw
        if is_last:
            marker = 0 if has_eocd else 2
        else:
            marker = 2 if has_eocd else (0 if has_pk else 1)
    elif kind in JPG_LANGS:
        has_eoi = b"\xFF\xD9" in raw
        marker = (0 if has_eoi else 2) if is_last else (2 if has_eoi else 0)
    elif kind == "png":
        has_iend = b"IEND" in raw
        marker = (0 if has_iend else 2) if is_last else (2 if has_iend else 0)
    return (marker, forward, dist)


def _candidates(disk, info, chain, size, needed, kind, locked, excluded, radius):
    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    total_c = (disk.size() - data_lba * bps) // (spc * bps) + 2
    tail = chain[-1]
    is_last = (len(chain) + 1 == needed)
    blocked = set(chain) | set(locked) | set(excluded)

    if radius is None:
        order = list(range(tail + 1, total_c)) + list(range(tail - 1, 1, -1))
    else:
        order = list(range(tail + 1, min(total_c, tail + radius + 1)))
        order += list(range(tail - 1, max(1, tail - radius - 1), -1))

    prelim = []
    for cid in order:
        if cid in blocked:
            continue
        raw = disk.cluster(cid, data_lba, spc, bps)
        if not cluster_ok(raw, kind, is_last=is_last):
            continue
        prelim.append((_score_candidate(raw, cid, tail, kind, is_last), cid, raw))

    prelim.sort(key=lambda x: x[0])

    # Avoid testing hundreds of unrelated clusters per node; keep top scored matches
    prefix = _read_chain(disk, info, chain, size)
    valid = []
    for _, cid, raw in prelim[:32]:
        cand_payload = (prefix + raw)[:size] if is_last else (prefix + raw)
        if is_last:
            ok, _ = validator.validate(cand_payload, kind)
        else:
            ok, _ = validator.partial(cand_payload, kind)
        if ok:
            valid.append(cid)
            # For huge files with tight stream semantics, keep branching compact
            if len(valid) >= (8 if len(chain) < 64 else 4):
                break
    return valid


def jpg_smoothness(raw):
    # Spatial row-to-row L1 continuity (lower = smoother, less splice discontinuity)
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


def _dfs(disk, info, start, size, needed, kind, locked, use_runs, max_nodes, deadline, pick_smooth=False):
    stack = [([start], False)]
    best = [start]
    nodes = 0
    seen_dead = set()
    had_branch = False
    solutions = []
    sol_deadline = deadline

    while stack and nodes < max_nodes and time.monotonic() < sol_deadline:
        cur, already_extended = stack.pop()
        if use_runs and not already_extended:
            cur = extend_run(disk, info, cur, size, needed, kind, locked)
        if len(cur) > len(best):
            best = list(cur)

        if len(cur) == needed:
            ok, payload, _ = _check_chain(disk, info, cur, size, needed, kind)
            if ok:
                if not pick_smooth or not had_branch:
                    return payload, cur, "ok"
                try:
                    score = jpg_smoothness(payload)
                except Exception:
                    score = (float("inf"), float("inf"))
                solutions.append((score, payload, list(cur)))
                if len(solutions) == 1:
                    # Bound extra time spent disambiguating ambiguous valid JPEGs
                    sol_deadline = min(deadline, time.monotonic() + 10.0)
                if len(solutions) >= 8:
                    break
            continue

        key = tuple(cur)
        if key in seen_dead:
            continue

        nodes += 1
        cands = []
        for rad in (64, 256, None):
            cands = _candidates(disk, info, cur, size, needed, kind, locked, (), radius=rad)
            if cands:
                break
        if not cands:
            seen_dead.add(key)
            continue
        if len(cands) > 1:
            had_branch = True

        for cid in reversed(cands):
            stack.append((cur + [cid], False))

    if solutions:
        solutions.sort(key=lambda s: s[0])
        _, payload, chain = solutions[0]
        return payload, chain, "ok"
    return b"", best, "incomplete"


def solve(disk, info, item, locked=None, max_nodes=250, max_seconds=25.0):
    # General run-extending + bounded DFS solver for strictly verifiable formats
    size = item.get("size", 0)
    csize = info["csize"]
    needed = (size + csize - 1) // csize
    start = item.get("cluster", 0)
    kind = (item.get("lang") or "txt").lower().lstrip(".")
    locked = locked or {}

    if start < 2 or needed <= 0:
        return b"", [], "skip"

    first = disk.cluster(start, info["data_lba"], info["spc"], info["bps"])
    if not cluster_ok(first, kind, is_last=(needed == 1)):
        return b"", [], "skip"

    if kind not in STRICT_SOLVE:
        return b"", extend_run(disk, info, [start], size, needed, kind, locked), "unsupported"

    deadline = time.monotonic() + max_seconds
    is_jpg = kind in JPG_LANGS

    # For small JPEGs, skip greedy run-extending so interleaved identical-encoder images
    # can be ranked cleanly by spatial row-smoothness across alternative valid chains
    if is_jpg and needed <= 32:
        payload, best, status = _dfs(disk, info, start, size, needed, kind, locked, False, max_nodes * 2, deadline, pick_smooth=True)
        if status == "ok":
            return payload, best, status
        return b"", best, "incomplete"

    # Pass 1: run-extending DFS (handles huge multi-run files in O(log run_len) checks)
    payload, best, status = _dfs(disk, info, start, size, needed, kind, locked, True, max_nodes, deadline, pick_smooth=is_jpg)
    if status == "ok":
        return payload, best, status

    # Pass 2: pure single-cluster DFS fallback for tightly interleaved small streams
    if needed <= 64 and time.monotonic() < deadline:
        payload2, best2, status2 = _dfs(disk, info, start, size, needed, kind, locked, False, max_nodes * 2, deadline, pick_smooth=is_jpg)
        if status2 == "ok":
            return payload2, best2, status2
        if len(best2) > len(best):
            best = best2

    return b"", best, "incomplete"


def runs(chain):
    # Count contiguous runs for concise logging
    if not chain:
        return 0
    count = 1
    for i in range(1, len(chain)):
        if chain[i] != chain[i - 1] + 1:
            count += 1
    return count
