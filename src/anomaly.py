import struct


def detect(disk, info, items):
    # Detect FS logical anomalies
    issues = []
    fs = info.get("fs", "UNKNOWN")
    total = disk.size()
    csize = info.get("csize") or 4096
    owners = {}

    if fs == "NTFS":
        nodes = {it["id"]: it for it in items if "id" in it}
        max_c = total // csize if csize else 0

        for it in items:
            if it["name"].startswith("$"):
                continue
            target = it.get("path") or it["name"]
            size = it.get("size", 0)
            runs = it.get("runs") or []

            # Check impossible or mismatched size
            if size > total:
                issues.append({"type": "size_mismatch", "severity": "high", "target": target, "detail": f"Declared size {size} exceeds volume {total}"})
            elif not it.get("is_dir") and not it.get("resident") and runs:
                alloc = sum(rlen for rlen, _ in runs) * csize
                if size > alloc:
                    issues.append({"type": "size_mismatch", "severity": "medium", "target": target, "detail": f"Declared size {size} exceeds allocated runs {alloc}"})

            # Check orphaned parent and directory loops
            pid = it.get("parent_id", 5)
            if pid != 5:
                parent = nodes.get(pid)
                if parent is None:
                    issues.append({"type": "orphan_parent", "severity": "medium", "target": target, "detail": f"Parent MFT record {pid} missing"})
                elif not parent.get("is_dir"):
                    issues.append({"type": "orphan_parent", "severity": "medium", "target": target, "detail": f"Parent MFT record {pid} reallocated to non-directory {parent['name']}"})
                else:
                    seen = {it.get("id")}
                    cur = pid
                    while cur in nodes and cur != 5:
                        if cur in seen:
                            issues.append({"type": "dir_loop", "severity": "high", "target": target, "detail": f"Directory cycle at MFT record {cur}"})
                            break
                        seen.add(cur)
                        cur = nodes[cur].get("parent_id", 5)

            # Check out-of-bounds and cross-linked clusters
            for rlen, lcn in runs:
                if lcn < 0 or (max_c and lcn + rlen > max_c):
                    issues.append({"type": "bad_cluster", "severity": "high", "target": target, "detail": f"Data run LCN {lcn}..{lcn + rlen - 1} out of bounds"})
                    continue
                for c in range(lcn, lcn + rlen):
                    prev = owners.get(c)
                    if prev and prev != target:
                        issues.append({"type": "cross_link", "severity": "high", "target": target, "detail": f"Cluster {c} shared with {prev}"})
                        break
                    owners[c] = target

    elif fs.startswith("FAT"):
        bps = info.get("bps", 512)
        spc = info.get("spc", 8)
        res = info.get("res", 1)
        data_lba = info.get("data_lba", 0)
        fat_off = res * bps
        max_c = (total - data_lba * bps) // (spc * bps) + 2 if spc and bps else 2
        bad_val = {"FAT12": 0x0FF7, "FAT16": 0xFFF7, "FAT32": 0x0FFFFFF7}.get(fs, 0xFFF7)
        eoc_val = {"FAT12": 0x0FF8, "FAT16": 0xFFF8, "FAT32": 0x0FFFFFF8}.get(fs, 0xFFF8)

        for it in items:
            target = it.get("path") or it["name"]
            size = it.get("size", 0)
            sc = it.get("cluster", 0)

            # Check impossible size
            if size > total:
                issues.append({"type": "size_mismatch", "severity": "high", "target": target, "detail": f"Declared size {size} exceeds volume {total}"})

            if sc == 0:
                continue
            if sc < 2 or sc >= max_c:
                issues.append({"type": "bad_cluster", "severity": "high", "target": target, "detail": f"Start cluster {sc} out of bounds (max {max_c - 1})"})
                continue

            # Trace FAT chain for cycles, bad clusters, size, and cross-links
            if not it.get("deleted"):
                seen = set()
                cur = sc
                chain = []
                while 2 <= cur < max_c:
                    if cur in seen:
                        kind = "dir_loop" if it.get("is_dir") else "cross_link"
                        issues.append({"type": kind, "severity": "high", "target": target, "detail": f"FAT cluster loop at cluster {cur}"})
                        break
                    seen.add(cur)
                    chain.append(cur)
                    if fs == "FAT32":
                        off = fat_off + cur * 4
                        nxt = (struct.unpack_from("<I", disk.read(off, 4))[0] & 0x0FFFFFFF) if off + 4 <= total else eoc_val
                    elif fs == "FAT16":
                        off = fat_off + cur * 2
                        nxt = struct.unpack_from("<H", disk.read(off, 2))[0] if off + 2 <= total else eoc_val
                    else:
                        off = fat_off + (cur * 3) // 2
                        val = struct.unpack_from("<H", disk.read(off, 2))[0] if off + 2 <= total else eoc_val
                        nxt = (val >> 4) if (cur & 1) else (val & 0x0FFF)
                    if nxt == bad_val:
                        issues.append({"type": "bad_cluster", "severity": "high", "target": target, "detail": f"Points to BAD cluster {cur}"})
                        break
                    if nxt >= eoc_val or nxt < 2:
                        break
                    cur = nxt

                if not it.get("is_dir") and size > len(chain) * csize:
                    issues.append({"type": "size_mismatch", "severity": "medium", "target": target, "detail": f"Declared size {size} exceeds FAT chain {len(chain) * csize}"})

                for c in chain:
                    prev = owners.get(c)
                    if prev and prev != target:
                        issues.append({"type": "cross_link", "severity": "high", "target": target, "detail": f"Cluster {c} shared with {prev}"})
                        break
                    owners[c] = target
            else:
                prev = owners.get(sc)
                if prev and prev != target and not it.get("is_dir"):
                    issues.append({"type": "cross_link", "severity": "medium", "target": target, "detail": f"Deleted start cluster {sc} overlaps {prev}"})
                elif not it.get("is_dir"):
                    owners[sc] = target

    return issues
