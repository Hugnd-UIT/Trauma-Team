import struct
import importlib
from collections import Counter

VALID_BPS = (512, 1024, 2048, 4096)
VALID_SPC = (1, 2, 4, 8, 16, 32, 64, 128)


def parse(raw):
    # Parse volume boot sector
    if len(raw) < 512 or raw[510:512] != b"\x55\xaa":
        return {"fs": "UNKNOWN", "error": "Invalid boot signature"}

    oem = raw[3:11].decode("ascii", errors="ignore").strip()
    bps = struct.unpack_from("<H", raw, 0x0B)[0] or 512
    spc = raw[0x0D] or 8
    if bps not in VALID_BPS or spc not in VALID_SPC:
        return {"fs": "UNKNOWN", "error": "Invalid BPB geometry"}
    csize = bps * spc

    # Detect NTFS
    if "NTFS" in oem:
        mft = struct.unpack_from("<q", raw, 0x30)[0]
        mirr = struct.unpack_from("<q", raw, 0x38)[0]
        secs = struct.unpack_from("<Q", raw, 0x28)[0]
        rval = struct.unpack_from("<b", raw, 0x40)[0]
        rsize = (1 << -rval) if rval < 0 else (rval * csize if rval > 0 else 1024)
        if rsize < 512 or rsize > 65536:
            rsize = 1024
        return {
            "fs": "NTFS",
            "oem": oem,
            "bps": bps,
            "spc": spc,
            "csize": csize,
            "rec_size": rsize,
            "sectors": secs + 1 if secs > 0 else 0,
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
        secs = struct.unpack_from("<I", raw, 0x20)[0]
        bk = struct.unpack_from("<H", raw, 0x32)[0]
        return {
            "fs": "FAT32",
            "oem": oem,
            "bps": bps,
            "spc": spc,
            "csize": csize,
            "sectors": secs,
            "res": res,
            "fats": fats,
            "spf": spf,
            "root": root,
            "backup_vbr": bk,
            "data_lba": res + (fats * spf)
        }

    # Detect FAT12/16
    f16 = raw[0x36:0x3E].decode("ascii", errors="ignore").strip()
    if "FAT16" in f16 or "FAT12" in f16 or "FAT" in oem:
        res = struct.unpack_from("<H", raw, 0x0E)[0]
        fats = raw[0x10]
        entries = struct.unpack_from("<H", raw, 0x11)[0]
        spf = struct.unpack_from("<H", raw, 0x16)[0]
        secs = struct.unpack_from("<H", raw, 0x13)[0] or struct.unpack_from("<I", raw, 0x20)[0]
        rdet_lba = res + (fats * spf)
        rdet_sec = (entries * 32 + bps - 1) // bps
        return {
            "fs": "FAT12" if "FAT12" in f16 else "FAT16",
            "oem": oem,
            "bps": bps,
            "spc": spc,
            "csize": csize,
            "sectors": secs,
            "res": res,
            "fats": fats,
            "entries": entries,
            "spf": spf,
            "rdet_lba": rdet_lba,
            "data_lba": rdet_lba + rdet_sec
        }

    return {"fs": "UNKNOWN", "oem": oem}


def detect(disk, sectors=None):
    # Read primary boot sector
    info = parse(disk.sector(0))
    if info.get("fs") != "UNKNOWN":
        return info

    total = disk.size()
    limit_sec = sectors if sectors else (total // 512)

    # Probe FAT32 backup VBR
    max_res = min(limit_sec, 64)
    probes = ([6] if max_res > 6 else []) + [i for i in range(1, max_res) if i != 6]
    for lba in probes:
        raw = disk.sector(lba)
        b = parse(raw)
        if b.get("fs") == "FAT32" and b.get("backup_vbr", 0) in (0, lba):
            b["recovered"] = f"backup_vbr_{lba}"
            return b

    # Probe NTFS backup VBR near end of volume
    for lba in range(limit_sec - 1, max(0, limit_sec - 17), -1):
        bend = parse(disk.sector(lba))
        if bend.get("fs") == "NTFS":
            bend["recovered"] = "backup_vbr_end"
            return bend

    # Infer FAT SDET or NTFS MFT geometry in one scan
    scan_bytes = min(total, limit_sec * 512)
    sdets = []
    chunk = 1048576
    pos = 0
    ntfs_mod = None
    while pos < scan_bytes:
        buf = disk.read(pos, min(chunk + 4096, scan_bytes - pos))
        if not buf or len(buf) < 64:
            break
        end = min(len(buf) - 63, chunk)
        for off in range(0, end, 512):
            if buf[off:off + 4] == b"FILE" and off + 1024 <= len(buf):
                if ntfs_mod is None:
                    ntfs_mod = importlib.import_module("file-systems.ntfs.ntfs-info")
                alloc = struct.unpack_from("<I", buf, off + 0x1C)[0]
                rsize = alloc if alloc in (1024, 4096) and off + alloc <= len(buf) else 1024
                rec = ntfs_mod.record(buf[off:off + rsize], 0)
                if rec and rec["name"] == "$MFT" and rec["runs"]:
                    mft_lcn = rec["runs"][0][1]
                    mft_lba = (pos + off) // 512
                    if mft_lcn > 0 and mft_lba % mft_lcn == 0:
                        spc = mft_lba // mft_lcn
                        if spc in VALID_SPC:
                            return {
                                "fs": "NTFS",
                                "oem": "NTFS",
                                "bps": 512,
                                "spc": spc,
                                "csize": spc * 512,
                                "rec_size": rsize,
                                "mft_cluster": mft_lcn,
                                "mft_lba": mft_lba,
                                "recovered": "mft_geometry"
                            }
            if buf[off:off + 11] == b".          " and (buf[off + 11] & 0x10) and buf[off + 32:off + 43] == b"..         " and (buf[off + 43] & 0x10):
                lo = struct.unpack_from("<H", buf, off + 0x1A)[0]
                hi = struct.unpack_from("<H", buf, off + 0x14)[0]
                cid = (hi << 16) | lo
                if cid >= 2:
                    sdets.append(((pos + off) // 512, cid))
        pos += chunk

    if len(sdets) >= 2:
        votes = Counter()
        for i in range(len(sdets)):
            m, a = sdets[i]
            for j in range(i + 1, len(sdets)):
                n, b = sdets[j]
                if a == b or (m - n) % (a - b) != 0:
                    continue
                sc = (m - n) // (a - b)
                dlba = m - (a - 2) * sc
                if sc in VALID_SPC and 0 < dlba <= min(m, n):
                    votes[(sc, dlba)] += 1
        if votes:
            (spc, dlba), _ = votes.most_common(1)[0]
            max_cid = max(c for _, c in sdets)

            # Probe RDET start dynamically backward from data_lba
            rdet_lba = dlba
            for lba in range(dlba - 1, max(0, dlba - 65), -1):
                sec = disk.sector(lba)
                if len(sec) < 512:
                    break
                valid_sec = True
                has_entry = False
                for eo in range(0, 512, 32):
                    ent = sec[eo:eo + 32]
                    if ent[0] == 0x00:
                        if any(ent):
                            valid_sec = False
                            break
                        continue
                    attr = ent[0x0B]
                    if attr == 0x0F:
                        has_entry = True
                        continue
                    if (attr & ~0x3F) != 0:
                        valid_sec = False
                        break
                    name_bytes = ent[1:11] if ent[0] == 0xE5 else ent[:11]
                    if any(ch < 0x20 or ch > 0x7E for ch in name_bytes):
                        valid_sec = False
                        break
                    has_entry = True
                if not valid_sec:
                    break
                if has_entry:
                    rdet_lba = lba

            rdet_secs = dlba - rdet_lba
            return {
                "fs": "FAT32" if max_cid > 65535 else "FAT16",
                "bps": 512,
                "spc": spc,
                "csize": spc * 512,
                "res": 1,
                "fats": 2,
                "entries": rdet_secs * 16,
                "rdet_lba": rdet_lba,
                "data_lba": dlba,
                "sdets": [lba for lba, _ in sdets],
                "recovered": "sdet_geometry"
            }

    return info
