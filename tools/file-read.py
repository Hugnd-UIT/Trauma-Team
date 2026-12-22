import importlib

validator = importlib.import_module("tools.file-valid")
BINARY = {"png", "jpg", "jpeg", "zip", "docx", "xlsx", "pptx", "pdf", "ole", "doc", "xls", "ppt", "bin"}


def hexview(raw, limit=512):
    # Format hex preview
    lines = []
    shown = raw[:limit]
    for off in range(0, len(shown), 16):
        chunk = shown[off:off + 16]
        hex_str = " ".join(f"{b:02x}" for b in chunk)
        asc_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{off:04x}: {hex_str:<48}  |{asc_str}|")

    return "\n".join(lines)


def execute(disk, info, args, target_size=None, fallback=None, lang="code"):
    # Parse target chain
    chain = validator.parse(args, fallback=fallback)
    if not chain:
        return "Error: chain is empty. Provide cluster chain of the file to read."

    mode = args.get("mode", "tail").lower()
    try:
        count = int(args.get("count", args.get("clusters", 1)))
    except Exception:
        count = 1

    count = max(1, min(count, len(chain)))

    # Select target slice
    if mode == "head":
        picked = chain[:count]
    elif mode == "range":
        s_raw = args.get("start_cluster", args.get("from_cluster", chain[0]))
        e_raw = args.get("end_cluster", args.get("to_cluster", chain[-1]))
        try:
            start_c, end_c = int(s_raw), int(e_raw)
        except Exception:
            start_c, end_c = chain[0], chain[-1]

        if start_c in chain and end_c in chain:
            s_idx, e_idx = chain.index(start_c), chain.index(end_c)
            picked = chain[s_idx:e_idx + 1] if s_idx <= e_idx else chain[e_idx:s_idx + 1]
        else:
            picked = [c for c in chain if min(start_c, end_c) <= c <= max(start_c, end_c)] or chain[-count:]
    else:
        picked = chain[-count:]

    # Read selected clusters
    data_lba = info.get("data_lba", 0)
    spc = info.get("spc", 1)
    bps = info.get("bps", 512)
    payload = b"".join(disk.cluster(c, data_lba, spc, bps) for c in picked)

    clean = (args.get("lang") or lang or "code").lower().lstrip(".")
    label = str(picked) if len(picked) <= 10 else f"[{picked[0]}..{picked[-1]}] ({len(picked)} clusters)"
    header = f"=== File content of clusters {label} ==="

    if clean in BINARY:
        return f"{header}\n{hexview(payload)}"

    lines = payload.decode("utf-8", errors="ignore").rstrip("\x00").splitlines()
    return "\n".join([header] + [f"{i:4d} | {line}" for i, line in enumerate(lines, 1)])
