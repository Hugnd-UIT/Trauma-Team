import struct
import importlib

fat = importlib.import_module("file-systems.fat.fat-info")
EXTS = fat.EXTS
lfn = fat.lfn


def scan(disk, info):
    # Initialize FAT32 scan
    files = []
    spc = info.get("spc", 8)
    bps = info.get("bps", 512)
    data_lba = info.get("data_lba", 0)
    res = info.get("res", 32)
    root = info.get("root", 2)
    fat_off = res * bps

    limit = (disk.size() - data_lba * bps) // (spc * bps) + 2
    queue = [(root, "/", False)]
    seen = set()

    while queue:
        start_dir, parent, parent_del = queue.pop(0)
        if start_dir in seen or start_dir < 2 or start_dir >= limit:
            continue
        seen.add(start_dir)

        # Follow directory FAT chain
        chain = []
        cur = start_dir
        while 2 <= cur < limit and cur not in chain:
            chain.append(cur)
            off = fat_off + cur * 4
            if off + 4 > disk.size():
                break
            nxt = struct.unpack_from("<I", disk.read(off, 4))[0] & 0x0FFFFFFF
            if nxt >= 0x0FFFFFF8 or nxt < 2:
                break
            cur = nxt

        # Read directory clusters
        raw = b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain)
        if not raw:
            continue

        parts = []
        for i in range(0, len(raw), 32):
            entry = raw[i:i + 32]
            if len(entry) < 32 or entry[0] == 0x00:
                break

            attr = entry[0x0B]
            if attr != 0x0F and (attr & ~0x3F) != 0:
                continue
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

            # Extract cluster and size
            hi = struct.unpack_from("<H", entry, 0x14)[0]
            lo = struct.unpack_from("<H", entry, 0x1A)[0]
            start = (hi << 16) | lo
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

            if is_dir and start >= 2:
                queue.append((start, path, deleted))

    return files
