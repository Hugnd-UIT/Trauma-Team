import os
import json
import struct
import hashlib
import importlib
from datetime import datetime, timezone

scorer = importlib.import_module("tools.hex-score")


def digest(path):
    # Stream-hash file in 1 MB chunks
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            buf = f.read(1048576)
            if not buf:
                break
            h.update(buf)
            total += len(buf)
    return h.hexdigest(), total


def _disk_ext(disk, rel_off, length):
    raw = disk.read(rel_off, length)
    abs_off = disk.base_off + rel_off
    return {
        "type": "disk",
        "lba": abs_off // 512,
        "offset": abs_off,
        "length": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def _resident_extents(disk, info, item, size):
    # Map NTFS resident $DATA bytes to exact raw disk slices (USA-aware)
    mft_off = item.get("mft_offset")
    res_off = item.get("resident_offset")
    if mft_off is None or res_off is None or size <= 0:
        return []
    rsize = info.get("rec_size", 1024)
    raw_rec = disk.read(mft_off, rsize)
    usa_off, usa_cnt = struct.unpack_from("<HH", raw_rec, 0x04) if len(raw_rec) >= 0x08 else (0, 0)
    usn = raw_rec[usa_off:usa_off + 2] if (usa_off >= 0x2A and usa_cnt >= 2 and usa_off + usa_cnt * 2 <= len(raw_rec)) else None

    fixups = {}
    if usn:
        for i in range(1, usa_cnt):
            soff = i * 512 - 2
            if soff + 2 <= len(raw_rec) and raw_rec[soff:soff + 2] == usn:
                fixups[soff] = usa_off + i * 2

    out = []
    cur = res_off
    end = res_off + size
    while cur < end:
        hit = next((s for s in sorted(fixups) if cur < s + 2 and end > s), None)
        if hit is None:
            out.append(_disk_ext(disk, mft_off + cur, end - cur))
            break
        if cur < hit:
            out.append(_disk_ext(disk, mft_off + cur, hit - cur))
            cur = hit
        take = min(end, hit + 2) - cur
        delta = cur - hit
        out.append(_disk_ext(disk, mft_off + fixups[hit] + delta, take))
        cur += take
    return out


def extents(disk, info, item, chain=None, slots=None):
    # Build exact disk byte-range extents for zero-fabrication proof
    size = item.get("size", 0)
    if size <= 0:
        return []

    fs = info.get("fs", "UNKNOWN")
    bps = info.get("bps", 512)
    spc = info.get("spc", 1)
    csize = info.get("csize", spc * bps)
    data_lba = info.get("data_lba", 0)

    if slots is not None:
        out = []
        i = 0
        n = len(slots)
        while i < n:
            if slots[i] is None:
                gap_len = 0
                g_idxs = []
                while i < n and slots[i] is None:
                    g_idxs.append(i)
                    gap_len += min(csize, max(0, size - i * csize))
                    i += 1
                if gap_len > 0:
                    out.append({"type": "gap", "slots": g_idxs, "length": gap_len})
            else:
                start_c = slots[i]
                run_len = min(csize, max(0, size - i * csize))
                prev_c = start_c
                i += 1
                while i < n and slots[i] == prev_c + 1:
                    prev_c = slots[i]
                    run_len += min(csize, max(0, size - i * csize))
                    i += 1
                rel_off = (data_lba + (start_c - 2) * spc) * bps
                if run_len > 0:
                    out.append(_disk_ext(disk, rel_off, run_len))
        return out

    if item.get("carved") and item.get("offset") is not None:
        return [_disk_ext(disk, item["offset"], size)]

    if item.get("resident"):
        return _resident_extents(disk, info, item, size)

    if fs == "NTFS" and item.get("runs"):
        out = []
        rem = size
        for rlen, lcn in item["runs"]:
            if rem <= 0:
                break
            take = min(rem, rlen * csize)
            out.append(_disk_ext(disk, lcn * csize, take))
            rem -= take
        return out

    if fs.startswith("FAT") and chain:
        ints = [c for c in chain if isinstance(c, int) and c >= 2]
        out = []
        rem = size
        i = 0
        while i < len(ints) and rem > 0:
            start_c = ints[i]
            cnt = 1
            while i + cnt < len(ints) and ints[i + cnt] == start_c + cnt:
                cnt += 1
            take = min(rem, cnt * csize)
            rel_off = (data_lba + (start_c - 2) * spc) * bps
            out.append(_disk_ext(disk, rel_off, take))
            rem -= take
            i += cnt
        return out

    return []


def decisions(disk, info, chain, lang, method):
    # Explainability log for fragmented cluster jumps
    if not chain or not info.get("fs", "").startswith("FAT"):
        return []
    ints = [c for c in chain if isinstance(c, int) and c >= 2]
    if len(ints) < 2:
        return []
    data_lba = info.get("data_lba", 0)
    spc = info.get("spc", 1)
    bps = info.get("bps", 512)
    out = []
    for i in range(len(ints) - 1):
        if ints[i + 1] == ints[i] + 1:
            continue
        win = b"".join(disk.cluster(c, data_lba, spc, bps) for c in ints[max(0, i - 2):i + 1])
        nxt = disk.cluster(ints[i + 1], data_lba, spc, bps)
        ranked = scorer.rank(win, [(ints[i + 1], nxt)], lang or "txt")
        r = ranked[0] if ranked else {}
        out.append({
            "step": i,
            "from": ints[i],
            "to": ints[i + 1],
            "method": method,
            "score": r.get("score", 0.0),
            "ncd": r.get("ncd", 0.0),
            "bigram": r.get("bigram", 0.0),
            "seam_jsd": r.get("seam_jsd", 0.0),
        })
    return out


def entry(disk, info, item, res, method, status="complete", chain=None, slots=None, verification=None, out_root=None):
    # Build single file proof record
    path = res["path"]
    rel = os.path.relpath(path, out_root).replace("\\", "/") if out_root else path.replace("\\", "/")
    exts = extents(disk, info, item, chain=chain, slots=slots)
    disk_bytes = sum(e["length"] for e in exts if e["type"] == "disk")
    size = res["size"]
    rec = {
        "name": os.path.basename(path),
        "source_path": item.get("path") or item["name"],
        "output_path": rel,
        "status": status,
        "method": method,
        "partition": res.get("partition", ""),
        "fs": info.get("fs", "UNKNOWN"),
        "size": size,
        "disk_backed_bytes": disk_bytes,
        "recovery_rate": round(disk_bytes / size, 4) if size > 0 else 1.0,
        "output_sha256": res["sha256"],
        "extents": exts,
        "verification": verification or {},
        "decisions": decisions(disk, info, chain, item.get("lang"), method) if status == "complete" else [],
    }
    if status == "partial":
        rec["gap_slots"] = res.get("gap_slots", [])
    return rec


def write(img, entries, out_root):
    # Write verifiable proof.json certificate
    os.makedirs(out_root, exist_ok=True)
    img_sha, img_size = digest(img)
    complete = sum(1 for e in entries if e["status"] == "complete")
    partial = sum(1 for e in entries if e["status"] == "partial")
    path = os.path.join(out_root, "proof.json")
    doc = {
        "version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "image": img,
        "image_size": img_size,
        "image_sha256": img_sha,
        "file_count": len(entries),
        "complete_count": complete,
        "partial_count": partial,
        "files": entries,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    return path
