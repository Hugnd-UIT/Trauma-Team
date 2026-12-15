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


def gpt(disk):
    # Parse GPT header
    head = disk.read(512, 512)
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
            "scheme": "GPT"
        })
        idx += 1
    return parts


def scan(disk):
    # Probe partition schemes
    disk.partition(0)
    sec0 = disk.sector(0)

    parts = gpt(disk)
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

    # Fallback raw volume
    fs = detect.parse(sec0).get("fs", "UNKNOWN")
    return [{
        "index": 1,
        "name": "Volume 1",
        "start_lba": 0,
        "sectors": disk.size() // 512,
        "fs": fs,
        "scheme": "RAW"
    }]
