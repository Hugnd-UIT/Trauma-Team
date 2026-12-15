import struct


def parse(raw):
    if len(raw) < 512:
        return {"fs": "UNKNOWN", "error": "Sector too small"}
    if raw[510:512] != b"\x55\xaa":
        return {"fs": "UNKNOWN", "error": "Invalid boot signature"}

    oem = raw[3:11].decode("ascii", errors="ignore").strip()
    bps = struct.unpack_from("<H", raw, 0x0B)[0] or 512
    spc = raw[0x0D] or 8
    csize = bps * spc

    # Detect NTFS
    if "NTFS" in oem:
        mft = struct.unpack_from("<q", raw, 0x30)[0]
        mirr = struct.unpack_from("<q", raw, 0x38)[0]
        return {
            "fs": "NTFS",
            "oem": oem,
            "bps": bps,
            "spc": spc,
            "csize": csize,
            "mft_cluster": mft,
            "mft_lba": mft * spc,
            "mftmirr_cluster": mirr,
            "mftmirr_lba": mirr * spc
        }

    # Detect FAT32
    f32 = raw[0x52:0x5A].decode("ascii", errors="ignore").strip()
    if "FAT32" in f32 or "FAT32" in oem:
        res = struct.unpack_from("<H", raw, 0x0E)[0]
        fats = raw[0x10]
        spf = struct.unpack_from("<I", raw, 0x24)[0]
        root = struct.unpack_from("<I", raw, 0x2C)[0] or 2
        return {
            "fs": "FAT32",
            "oem": oem,
            "bps": bps,
            "spc": spc,
            "csize": csize,
            "res": res,
            "fats": fats,
            "spf": spf,
            "root": root,
            "data_lba": res + (fats * spf)
        }

    # Detect FAT12/16
    f16 = raw[0x36:0x3E].decode("ascii", errors="ignore").strip()
    if "FAT16" in f16 or "FAT12" in f16 or "FAT" in oem:
        res = struct.unpack_from("<H", raw, 0x0E)[0]
        fats = raw[0x10]
        entries = struct.unpack_from("<H", raw, 0x11)[0]
        spf = struct.unpack_from("<H", raw, 0x16)[0]
        rdet_lba = res + (fats * spf)
        rdet_sec = (entries * 32 + bps - 1) // bps
        return {
            "fs": "FAT12" if "FAT12" in f16 else "FAT16",
            "oem": oem,
            "bps": bps,
            "spc": spc,
            "csize": csize,
            "res": res,
            "fats": fats,
            "entries": entries,
            "spf": spf,
            "rdet_lba": rdet_lba,
            "data_lba": rdet_lba + rdet_sec
        }

    return {"fs": "UNKNOWN", "oem": oem}


def detect(disk):
    return parse(disk.sector(0))
