import importlib

ev = importlib.import_module("model.eval")


def score(a, b, lang=""):
    # Score single cluster pair
    return ev.score(a, b, lang)


def rank(tail, cands, lang=""):
    # Rank candidate (cid, raw) list with explainable scores
    return ev.rank(tail, cands, lang)


def matrix(clusters, lang=""):
    # Build pairwise N x N affinity matrix
    return ev.matrix(clusters, lang)


def execute(disk, info, args, chain=None, lang="code", exclude=None):
    # Candidate cluster scorer tool for ReAct agent
    cands_in = args.get("candidates") or args.get("clusters") or []
    if not chain or not cands_in:
        return "Error: hex_score requires active chain and candidate cluster list."

    data_lba = info["data_lba"]
    spc = info["spc"]
    bps = info["bps"]
    slang = (args.get("lang") or lang).lower().lstrip(".")
    blocked = set(chain) | set(exclude or [])

    tail_raw = b"".join(disk.cluster(c, data_lba, spc, bps) for c in chain[-3:])
    pairs = []
    for cid in cands_in:
        if isinstance(cid, int) and cid not in blocked:
            raw = disk.cluster(cid, data_lba, spc, bps)
            if raw and any(raw):
                pairs.append((cid, raw))

    if not pairs:
        return "No valid non-empty candidate clusters to score."

    ranked = rank(tail_raw, pairs, slang)
    mode = "xgboost" if ev.load() is not None else "statistical"
    lines = [f"Hex score {mode} ranking for {len(ranked)} candidates:"]
    for item in ranked:
        lines.append(
            f"- Cluster {item['cluster']}: score={item['score']:.3f} "
            f"ncd={item['ncd']:.3f} bigram={item['bigram']:.3f} seam_jsd={item['seam_jsd']:.3f} tokens={item['tokens']:.3f}"
        )
    return "\n".join(lines)
