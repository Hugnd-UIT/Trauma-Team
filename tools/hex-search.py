import math

BINARY = {"png", "jpg", "jpeg", "zip", "docx", "xlsx", "pptx", "pdf", "ole", "doc", "xls", "ppt", "bin"}


def entropy(raw):
    # Compute Shannon entropy
    if not raw:
        return 0.0
    counts = [0] * 256
    for b in raw:
        counts[b] += 1
    total = len(raw)
    ent = 0.0
    for freq in counts:
        if freq > 0:
            prob = freq / total
            ent -= prob * math.log2(prob)
    return ent


def find(disk, pattern, limit=5, chunk=1048576):
    # Scan byte pattern
    pat = pattern.encode("utf-8") if isinstance(pattern, str) else pattern
    hits = []
    total = disk.size()
    pos = 0

    while pos < total and len(hits) < limit:
        buf = disk.read(pos, chunk + len(pat))
        if not buf:
            break
        idx = 0
        while True:
            idx = buf.find(pat, idx)
            if idx == -1:
                break
            hits.append(pos + idx)
            if len(hits) >= limit:
                break
            idx += len(pat)
        pos += chunk

    return hits


def candidates(disk, cur, data_lba, spc, bps, radius=50, limit=8, exclude=None, lang="code"):
    # Build search order
    csize = spc * bps
    total = (disk.size() - data_lba * bps) // csize + 2
    out = []
    seen = set(exclude or [])
    seen.add(cur)

    order = list(range(cur + 1, min(total, cur + radius + 1)))
    order += list(range(cur - 1, max(1, cur - radius - 1), -1))
    is_bin = (lang.lower().lstrip(".") if lang else "code") in BINARY

    # Inspect candidate clusters
    for cid in order:
        if cid in seen:
            continue
        raw = disk.cluster(cid, data_lba, spc, bps)
        if not raw or raw[:4] == b"\x00\x00\x00\x00":
            continue
        body = raw.rstrip(b"\x00")
        if len(body) < 64:
            continue
        ent = entropy(body)

        if is_bin:
            if ent >= 2.0:
                preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in body[:60]).strip()
                tag = ""
                if b"IEND" in body:
                    tag = " [PNG IEND marker found]"
                elif b"\xFF\xD9" in body:
                    tag = " [JPEG EOI marker found]"
                elif b"PK\x05\x06" in body:
                    tag = " [ZIP EOCD marker found]"
                elif b"PK\x01\x02" in body:
                    tag = " [ZIP Central Directory found]"
                elif b"PK\x03\x04" in body or b"PK" in body:
                    tag = " [ZIP/DOCX marker found]"
                elif b"%%EOF" in body:
                    tag = " [PDF EOF marker found]"
                elif b"\xD0\xCF\x11\xE0" in body or b"WordDocument" in body or b"Workbook" in body:
                    tag = " [OLE2 Compound Doc marker found]"
                out.append({"cluster": cid, "entropy": round(ent, 2), "preview": preview + tag})
                if len(out) >= limit:
                    break
        else:
            sample = body[:64]
            ascii_cnt = sum(1 for b in sample if 32 <= b <= 126 or b in (10, 13, 9))
            if ascii_cnt / len(sample) < 0.65:
                continue
            if 2.5 <= ent <= 7.0:
                preview = "".join(chr(b) if 32 <= b <= 126 else " " for b in body[:80]).strip()
                out.append({"cluster": cid, "entropy": round(ent, 2), "preview": preview})
                if len(out) >= limit:
                    break

    return out


def search(disk, data_lba, spc, bps, cluster=None, radius=50, limit=8, pattern=None, exclude=None, lang="code"):
    # Search pattern first
    out = []
    if pattern:
        for off in find(disk, pattern, limit=limit * 2):
            sec = off // bps
            if sec >= data_lba:
                cid = 2 + (sec - data_lba) // spc
                if exclude and cid in exclude:
                    continue
                out.append({"cluster": cid, "offset": off, "preview": str(pattern)})
                if len(out) >= limit:
                    break
    if not out and cluster is not None:
        return candidates(disk, cluster, data_lba, spc, bps, radius=radius, limit=limit, exclude=exclude, lang=lang)
    return out


def execute(disk, info, args, chain=None, lang="code"):
    # Resolve search arguments
    cid = args.get("cluster")
    if cid is None:
        cid = chain[-1] if chain else 2
    radius = args.get("radius", 50)
    limit = args.get("limit", 8)
    pattern = args.get("pattern")
    slang = args.get("lang") or lang

    cands = search(
        disk, info["data_lba"], info["spc"], info["bps"],
        cluster=cid, radius=radius, limit=limit,
        pattern=pattern, exclude=chain, lang=slang
    )
    if not cands:
        return f"No candidate clusters found within radius {radius} around cluster {cid}."

    # Format candidate report
    lines = []
    if chain:
        prev = chain[-1]
        prev_raw = disk.cluster(prev, info["data_lba"], info["spc"], info["bps"])
        prev_tail = "".join(chr(b) if (32 <= b <= 126 or b in (10, 9)) and b != 27 else "." for b in prev_raw[-120:]).strip()
        lines.append(f"Current chain tail from cluster {prev}:\n...{prev_tail}\n")
    lines.append(f"Found {len(cands)} candidate cluster entries:")
    for c in cands:
        lines.append(f"- Cluster {c['cluster']}: entropy={c.get('entropy', 0.0)} preview='{c.get('preview', '')}'")
    return "\n".join(lines)
