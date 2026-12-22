import struct
import importlib

EXTS = importlib.import_module("file-systems.fat.fat-info").EXTS


def runs(raw, start, end):
    # Decode NTFS data runs
    out = []
    pos = start
    lcn = 0
    while pos < end:
        b = raw[pos]
        if b == 0:
            break
        lsize = b & 0x0F
        osize = (b >> 4) & 0x0F
        pos += 1
        rlen = int.from_bytes(raw[pos:pos + lsize], "little", signed=False)
        pos += lsize
        roff = int.from_bytes(raw[pos:pos + osize], "little", signed=True)
        pos += osize
        lcn += roff
        out.append((rlen, lcn))

    return out


def record(rec, idx=0):
    # Parse MFT record
    if len(rec) < 1024 or rec[:4] != b"FILE":
        return None

    # Apply USA fixups
    usa_off, usa_cnt = struct.unpack_from("<HH", rec, 0x04)
    if usa_off >= 0x2A and usa_cnt >= 2 and usa_off + usa_cnt * 2 <= len(rec):
        usn = rec[usa_off:usa_off + 2]
        buf = bytearray(rec)
        for i in range(1, usa_cnt):
            soff = i * 512 - 2
            if soff + 2 <= len(buf) and buf[soff:soff + 2] == usn:
                buf[soff:soff + 2] = rec[usa_off + i * 2:usa_off + (i + 1) * 2]

        rec = bytes(buf)

    flags = struct.unpack_from("<H", rec, 0x16)[0]
    deleted = not bool(flags & 0x01)
    is_dir = bool(flags & 0x02)
    pos = struct.unpack_from("<H", rec, 0x14)[0]

    name = ""
    parent_id = 5
    size = 0
    resident = None
    res_off = None
    data_runs = []

    while pos < len(rec) - 8:
        atype, alen = struct.unpack_from("<II", rec, pos)
        if atype == 0xFFFFFFFF or alen == 0:
            break

        # Parse filename attribute
        if atype == 0x30:
            off = struct.unpack_from("<H", rec, pos + 0x14)[0]
            body = rec[pos + off:pos + alen]
            if len(body) >= 0x42:
                pid = int.from_bytes(body[0:6], "little")
                flen = body[0x40]
                ns = body[0x41]
                fn = body[0x42:0x42 + flen * 2].decode("utf-16le", errors="ignore")
                if ns != 2 or not name:
                    name = fn
                    parent_id = pid

        # Parse primary data attribute
        elif atype == 0x80 and rec[pos + 9] == 0:
            non_res = rec[pos + 8]
            if non_res == 0:
                dlen = struct.unpack_from("<I", rec, pos + 0x10)[0]
                doff = struct.unpack_from("<H", rec, pos + 0x14)[0]
                size = dlen
                res_off = pos + doff
                resident = rec[res_off:res_off + dlen]
            else:
                size = struct.unpack_from("<Q", rec, pos + 0x30)[0]
                roff = struct.unpack_from("<H", rec, pos + 0x20)[0]
                data_runs = runs(rec, pos + roff, pos + alen)

        pos += alen

    if not name or name == ".":
        return None

    ext = "." + name.split(".")[-1].lower() if "." in name else ""
    return {
        "id": idx,
        "name": name,
        "parent_id": parent_id,
        "size": size,
        "deleted": deleted,
        "is_dir": is_dir,
        "lang": EXTS.get(ext, ""),
        "resident": resident is not None,
        "resident_data": resident,
        "resident_offset": res_off,
        "cluster": data_runs[0][1] if data_runs else 0,
        "runs": data_runs
    }


def carve(disk, info=None, chunk=1048576, limit=2000):
    # Carve orphaned records
    rsize = (info or {}).get("rec_size", 1024)
    total = disk.size()
    files = []
    seen = set()
    pos = 0
    rid = 10000

    while pos < total and len(files) < limit:
        buf = disk.read(pos, chunk + rsize)
        if not buf or len(buf) < rsize:
            break

        idx = 0
        while True:
            idx = buf.find(b"FILE", idx)
            if idx == -1 or idx + rsize > len(buf):
                break
            off = pos + idx
            if off % 512 == 0:
                item = record(buf[idx:idx + rsize], rid)
                if item and item["name"] not in seen:
                    seen.add(item["name"])
                    item["offset"] = off
                    item["mft_offset"] = off
                    item["path"] = "/" + item["name"]
                    files.append(item)
                    rid += 1

            idx += 4

        pos += chunk

    return files


def scan(disk, info, limit=None):
    # Scan primary MFT
    files = []
    mft_lba = info.get("mft_lba", 0)
    bps = info.get("bps", 512)
    spc = info.get("spc", 8)
    rsize = info.get("rec_size", 1024)
    csize = spc * bps
    mft_off = mft_lba * bps

    nodes = {}
    empty = 0

    # Follow fragmented MFT runs
    mft_runs = []
    if mft_off + rsize <= disk.size():
        rec0 = record(disk.read(mft_off, rsize), 0)
        if rec0 and rec0["runs"]:
            mft_runs = rec0["runs"]

    if mft_runs:
        max_recs = limit if limit is not None else sum(rlen * csize for rlen, _ in mft_runs) // rsize
        idx = 0
        for rlen, lcn in mft_runs:
            run_bytes = rlen * csize
            run_off = lcn * csize
            for off in range(0, run_bytes, rsize):
                if idx >= max_recs or run_off + off + rsize > disk.size():
                    break
                rec = disk.read(run_off + off, rsize)
                item = record(rec, idx)
                if item:
                    item["mft_offset"] = run_off + off
                    nodes[idx] = item
                    files.append(item)

                idx += 1

            if idx >= max_recs:
                break
    elif mft_off < disk.size():
        max_recs = limit if limit is not None else max(0, (disk.size() - mft_off) // rsize)
        for idx in range(max_recs):
            off = mft_off + idx * rsize
            if off >= disk.size():
                break
            rec = disk.read(off, rsize)
            if len(rec) < rsize or rec[:4] != b"FILE":
                empty += 1
                if empty > 512:
                    break
                continue

            empty = 0
            item = record(rec, idx)
            if item:
                item["mft_offset"] = off
                nodes[idx] = item
                files.append(item)

    # Fallback MFT mirror
    if not files and "mftmirr_lba" in info:
        mirr_off = info["mftmirr_lba"] * bps
        if mirr_off < disk.size():
            for idx in range(32):
                off = mirr_off + idx * rsize
                if off >= disk.size():
                    break
                rec = disk.read(off, rsize)
                if len(rec) < rsize or rec[:4] != b"FILE":
                    continue
                item = record(rec, idx)
                if item:
                    item["mft_offset"] = off
                    nodes[idx] = item
                    files.append(item)

    # Fallback orphaned carve
    if not files:
        return carve(disk, info)

    # Reconstruct directory paths
    for item in files:
        parts = [item["name"]]
        pid = item["parent_id"]
        depth = 0
        while pid in nodes and pid != 5 and depth < 20:
            parent = nodes[pid]
            parts.insert(0, parent["name"])
            pid = parent["parent_id"]
            depth += 1

        item["path"] = "/" + "/".join(parts)

    return files
