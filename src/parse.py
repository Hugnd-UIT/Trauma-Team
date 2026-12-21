import struct
import importlib

detect = importlib.import_module("src.detect")

MBR_TYPES = {
    0x01: "FAT12",
    0x04: "FAT16",
    0x06: "FAT16",
    0x0E: "FAT16",
    0x0B: "FAT32",
    0x0C: "FAT32",
    0x07: "NTFS"
}


def mbr(raw):
    # Parse MBR entries
    if len(raw) < 512 or raw[510:512] != b"\x55\xaa":
        return []
    parts = []
    for i in range(4):
        entry = raw[0x1BE + i * 16:0x1CE + i * 16]
        status = entry[0]
        kind = entry[4]
        if status not in (0x00, 0x80):
            return []
        if kind == 0:
            continue
        start_lba = struct.unpack_from("<I", entry, 8)[0]
        sectors = struct.unpack_from("<I", entry, 12)[0]
        if start_lba == 0 or sectors == 0:
            continue
        parts.append({
            "index": i + 1,
            "status": status,
            "type_byte": kind,
            "start_lba": start_lba,
            "sectors": sectors,
            "scheme": "MBR"
        })
    return parts


def gpt(disk, lba=1, scheme="GPT"):
    # Parse primary or backup GPT header
    head = disk.read(lba * 512, 512)
    if len(head) < 512 or head[:8] != b"EFI PART":
        return []
    part_lba = struct.unpack_from("<Q", head, 0x48)[0]
    count = struct.unpack_from("<I", head, 0x50)[0]
    esize = struct.unpack_from("<I", head, 0x54)[0]
    if esize < 128 or count == 0:
        return []

    # Parse GPT entries
    parts = []
    idx = 1
    for i in range(min(count, 128)):
        raw = disk.read(part_lba * 512 + i * esize, esize)
        if len(raw) < 128:
            break
        guid = raw[:16]
        if guid == b"\x00" * 16:
            continue
        start_lba = struct.unpack_from("<Q", raw, 0x20)[0]
        end_lba = struct.unpack_from("<Q", raw, 0x28)[0]
        if end_lba < start_lba:
            continue
        name = raw[0x38:0x80].decode("utf-16le", errors="ignore").split("\x00")[0].strip()
        parts.append({
            "index": idx,
            "name": name,
            "type_guid": guid.hex(),
            "start_lba": start_lba,
            "sectors": end_lba - start_lba + 1,
            "scheme": scheme
        })
        idx += 1
    return parts


def scan(disk):
    # Probe partition schemes
    disk.partition(0)
    sec0 = disk.sector(0)
    total_sec = disk.size() // 512

    parts = gpt(disk, lba=1, scheme="GPT")
    if parts:
        for p in parts:
            sec = disk.read(p["start_lba"] * 512, 512)
            p["fs"] = detect.parse(sec).get("fs", "UNKNOWN")
        return parts

    parts = mbr(sec0)
    if parts:
        for p in parts:
            sec = disk.read(p["start_lba"] * 512, 512)
            fs = detect.parse(sec).get("fs", "UNKNOWN")
            if fs == "UNKNOWN" and p["type_byte"] in MBR_TYPES:
                fs = MBR_TYPES[p["type_byte"]]
            p["fs"] = fs
        return parts

    # Check raw volume at LBA 0
    fs = detect.parse(sec0).get("fs", "UNKNOWN")
    if fs != "UNKNOWN":
        return [{
            "index": 1,
            "name": "Volume 1",
            "start_lba": 0,
            "sectors": total_sec,
            "fs": fs,
            "scheme": "RAW"
        }]

    # Fallback backup GPT header at end of disk
    if total_sec > 34:
        parts = gpt(disk, lba=total_sec - 1, scheme="GPT_BACKUP")
        if parts:
            for p in parts:
                sec = disk.read(p["start_lba"] * 512, 512)
                p["fs"] = detect.parse(sec).get("fs", "UNKNOWN")
            return parts

    # Fallback sliding-window VBR scan for wiped MBR
    found = []
    skip_until = 0
    chunk = 1048576
    pos = 512
    scan_bytes = disk.size()
    while pos < scan_bytes:
        if skip_until * 512 > pos:
            pos = skip_until * 512
            continue
        buf = disk.read(pos, min(chunk, scan_bytes - pos))
        if not buf or len(buf) < 512:
            break
        for off in range(0, len(buf) - 511, 512):
            lba = (pos + off) // 512
            if lba < skip_until:
                continue
            sec = buf[off:off + 512]
            if sec[510:512] != b"\x55\xaa" or sec[0] not in (0xEB, 0xE9):
                continue
            info = detect.parse(sec)
            pfs = info.get("fs", "UNKNOWN")
            if pfs == "UNKNOWN":
                continue
            if pfs.startswith("FAT") and (info.get("fats", 0) not in (1, 2) or info.get("spf", 0) == 0 or info.get("res", 0) == 0):
                continue
            if pfs == "NTFS" and info.get("mft_cluster", 0) <= 0:
                continue
            psecs = info.get("sectors", 0)
            if psecs <= 0 or lba + psecs > total_sec + 1:
                continue
            found.append({
                "index": len(found) + 1,
                "name": f"Partition {len(found) + 1}",
                "start_lba": lba,
                "sectors": psecs,
                "fs": pfs,
                "scheme": "RECOVERED"
            })
            skip_until = lba + psecs
        pos += chunk

    if found:
        return found

    return [{
        "index": 1,
        "name": "Volume 1",
        "start_lba": 0,
        "sectors": total_sec,
        "fs": "UNKNOWN",
        "scheme": "RAW"
    }]
