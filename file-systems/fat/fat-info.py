import struct

EXTS = {
    ".c": "c", ".cpp": "cpp", ".cs": "cs", ".py": "py", ".h": "c",
    ".rs": "rs", ".go": "go", ".js": "js", ".ts": "ts", ".java": "java",
    ".json": "json", ".png": "png", ".jpg": "jpg", ".jpeg": "jpg",
    ".doc": "doc", ".xls": "xls", ".ppt": "ppt",
    ".docx": "docx", ".xlsx": "xlsx", ".pptx": "pptx",
    ".pdf": "pdf", ".zip": "zip", ".txt": "txt"
}


def lfn(entry):
    # Decode LFN record
    raw = entry[1:11] + entry[14:26] + entry[28:32]
    return raw.decode("utf-16le", errors="ignore").split("\x00")[0]


def chain(disk, info, start, limit=None):
    # Follow FAT12/16/32 cluster chain
    fs = info.get("fs", "")
    spc = info.get("spc", 8)
    bps = info.get("bps", 512)
    res = info.get("res", 1)
    data_lba = info.get("data_lba", 0)
    fat_off = res * bps
    max_c = (disk.size() - data_lba * bps) // (spc * bps) + 2
    out = []
    seen = set()
    cur = start
    while 2 <= cur < max_c and cur not in seen:
        seen.add(cur)
        out.append(cur)
        if limit and len(out) >= limit:
            break

        if fs == "FAT32":
            off = fat_off + cur * 4
            if off + 4 > disk.size():
                break
            nxt = struct.unpack_from("<I", disk.read(off, 4))[0] & 0x0FFFFFFF
            eoc = 0x0FFFFFF8
        elif fs == "FAT16":
            off = fat_off + cur * 2
            if off + 2 > disk.size():
                break
            nxt = struct.unpack_from("<H", disk.read(off, 2))[0]
            eoc = 0xFFF8
        elif fs == "FAT12":
            off = fat_off + (cur * 3) // 2
            if off + 2 > disk.size():
                break
            val = struct.unpack_from("<H", disk.read(off, 2))[0]
            nxt = (val >> 4) if (cur & 1) else (val & 0x0FFF)
            eoc = 0x0FF8
        else:
            break

        if nxt >= eoc or nxt < 2:
            break
        cur = nxt

    return out


def scan(disk, info):
    # Read root directory
    files = []
    spc = info.get("spc", 4)
    bps = info.get("bps", 512)
    data_lba = info.get("data_lba", 0)
    rdet_lba = info.get("rdet_lba", 0)
    entries = info.get("entries", 512)

    rdet = disk.read(rdet_lba * bps, entries * 32)
    queue = [(rdet, "/", False)]
    seen = set()
    limit = (disk.size() // bps - data_lba) // spc + 2
    orphans = list(info.get("sdets", [])) if info.get("recovered") == "sdet_geometry" else []

    # Walk directory entries
    while queue or orphans:
        if not queue:
            slba = orphans.pop(0)
            cid = (slba - data_lba) // spc + 2
            if 2 <= cid < limit and cid not in seen:
                seen.add(cid)
                sub = disk.cluster(cid, data_lba, spc, bps)
                if sub:
                    queue.append((sub, f"/sdet_{cid}", True))

            continue

        raw, parent, parent_del = queue.pop(0)
        parts = []

        for i in range(0, len(raw), 32):
            entry = raw[i:i + 32]
            if len(entry) < 32 or entry[0] == 0x00:
                break

            attr = entry[0x0B]
            if attr == 0x0F:
                parts.append(lfn(entry))
                continue
            if attr & 0x08:
                parts = []
                continue

            deleted = entry[0] == 0xE5 or parent_del
            is_dir = bool(attr & 0x10)

            # Decode entry name
            if parts:
                name = "".join(reversed(parts)).strip()
                parts = []
            else:
                raw_base = entry[1:8] if entry[0] == 0xE5 else entry[:8]
                base = raw_base.decode("ascii", errors="ignore").strip()
                ext = entry[8:11].decode("ascii", errors="ignore").strip()
                if entry[0] == 0xE5:
                    base = "_" + base
                name = f"{base}.{ext}" if ext else base

            if name in (".", "..") or not name:
                continue

            start = struct.unpack_from("<H", entry, 0x1A)[0]
            size = struct.unpack_from("<I", entry, 0x1C)[0]
            path = f"{parent.rstrip('/')}/{name}"
            ext = "." + name.split(".")[-1].lower() if "." in name else ""

            files.append({
                "name": name,
                "path": path,
                "parent": parent,
                "cluster": start,
                "size": size,
                "deleted": deleted,
                "is_dir": is_dir,
                "lang": EXTS.get(ext, "")
            })

            if is_dir and 2 <= start < limit and start not in seen:
                seen.add(start)
                sub = disk.cluster(start, data_lba, spc, bps)
                if sub:
                    queue.append((sub, path, deleted))

    return files
