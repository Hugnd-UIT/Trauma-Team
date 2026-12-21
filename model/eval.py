import os
import re
import zlib
import pickle
import random
import numpy as np
from sklearn.metrics import roc_auc_score, average_precision_score, confusion_matrix, precision_recall_fscore_support

ROOT = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(ROOT, "xgboost.pkl")
DATA_ROOT = os.path.join(os.path.dirname(ROOT), "data")

BINARY = {"zip", "docx", "xlsx", "pptx", "png", "jpg", "jpeg", "pdf", "ole", "doc", "xls", "ppt", "raw"}
COMPRESSED = {"zip", "docx", "xlsx", "pptx", "png", "jpg", "jpeg", "pdf"}
MAGICS = (b"PK\x03\x04", b"\x89PNG\r\n\x1a\n", b"\xFF\xD8\xFF", b"%PDF-", b"\xD0\xCF\x11\xE0")
TOKEN_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{2,}")

NAMES = [
    "ent_a", "ent_b", "ent_diff", "print_a", "print_b", "print_diff",
    "jsd", "cosine", "chi2", "l1",
    "ncd", "seam_ncd", "bigram_cos", "seam_bigram_cos", "trigram_cos", "seam_trigram_cos",
    "delta_jsd", "seam_delta_jsd", "ac1_diff", "ac2_diff", "sub_ent_diff", "sub_var_diff",
    "seam_jsd", "seam_cos", "seam_ent_diff", "token_jaccard", "indent_diff", "seam_break",
    "is_bin", "null_diff"
]

_CACHE = {"path": None, "clf": None}


def _stats(raw):
    # Compute histogram, entropy, printable and null ratios
    arr = np.frombuffer(raw, dtype=np.uint8)
    n = len(arr)
    if n == 0:
        return np.zeros(256, dtype=np.float64), 0.0, 0.0, 1.0
    cnt = np.bincount(arr, minlength=256).astype(np.float64)
    p = cnt / n
    nz = p[p > 0]
    ent = float(-(nz * np.log2(nz)).sum())
    pr = float((cnt[32:127].sum() + cnt[9] + cnt[10] + cnt[13]) / n)
    nr = float(cnt[0] / n)
    return p, ent, pr, nr


def _dist(pa, pb):
    # Compute JSD, cosine, chi2, L1 distances
    m = 0.5 * (pa + pb)
    mask_a = pa > 0
    mask_b = pb > 0
    kl_a = float((pa[mask_a] * np.log2(pa[mask_a] / m[mask_a])).sum()) if mask_a.any() else 0.0
    kl_b = float((pb[mask_b] * np.log2(pb[mask_b] / m[mask_b])).sum()) if mask_b.any() else 0.0
    jsd = min(1.0, max(0.0, 0.5 * (kl_a + kl_b)))
    na = float(np.linalg.norm(pa))
    nb = float(np.linalg.norm(pb))
    cos = float(np.dot(pa, pb) / (na * nb)) if (na > 0 and nb > 0) else 0.0
    chi = float(0.5 * (((pa - pb) ** 2) / (pa + pb + 1e-12)).sum())
    l1 = float(0.5 * np.abs(pa - pb).sum())
    return jsd, cos, chi, l1


def _ncd(a, b):
    # Normalized Compression Distance via zlib
    if not a or not b:
        return 1.0
    ca = len(zlib.compress(a, 1))
    cb = len(zlib.compress(b, 1))
    cab = len(zlib.compress(a + b, 1))
    hi = max(ca, cb)
    return min(1.5, max(0.0, (cab - min(ca, cb)) / hi)) if hi > 0 else 1.0


def _ngram_cos(a, b, order=2):
    # Fast hashed n-byte cosine similarity
    if len(a) < order or len(b) < order:
        return 0.0
    aa = np.frombuffer(a, dtype=np.uint8).astype(np.uint32)
    bb = np.frombuffer(b, dtype=np.uint8).astype(np.uint32)
    if order == 2:
        bins = 512
        ha = np.bincount(((aa[:-1] * 257 + aa[1:]) & 511), minlength=bins).astype(np.float64)
        hb = np.bincount(((bb[:-1] * 257 + bb[1:]) & 511), minlength=bins).astype(np.float64)
    else:
        bins = 1024
        ha = np.bincount(((aa[:-2] * 65599 + aa[1:-1] * 257 + aa[2:]) & 1023), minlength=bins).astype(np.float64)
        hb = np.bincount(((bb[:-2] * 65599 + bb[1:-1] * 257 + bb[2:]) & 1023), minlength=bins).astype(np.float64)
    na = float(np.linalg.norm(ha))
    nb = float(np.linalg.norm(hb))
    return float(np.dot(ha, hb) / (na * nb)) if (na > 0 and nb > 0) else 0.0


def _delta_jsd(a, b):
    # JSD over adjacent byte-delta distributions
    if len(a) < 2 or len(b) < 2:
        return 1.0
    aa = np.frombuffer(a, dtype=np.uint8)
    bb = np.frombuffer(b, dtype=np.uint8)
    da = ((aa[1:].astype(np.int16) - aa[:-1].astype(np.int16)) & 255).astype(np.uint8)
    db = ((bb[1:].astype(np.int16) - bb[:-1].astype(np.int16)) & 255).astype(np.uint8)
    pa = np.bincount(da, minlength=256).astype(np.float64) / len(da)
    pb = np.bincount(db, minlength=256).astype(np.float64) / len(db)
    return _dist(pa, pb)[0]


def _autocorr(raw):
    # Lag-1 and lag-2 byte autocorrelation
    arr = np.frombuffer(raw, dtype=np.uint8).astype(np.float64)
    if len(arr) < 4:
        return 0.0, 0.0
    centered = arr - arr.mean()
    denom = float(np.dot(centered, centered))
    if denom <= 1e-9:
        return 1.0, 1.0
    c1 = float(np.dot(centered[:-1], centered[1:]) / denom)
    c2 = float(np.dot(centered[:-2], centered[2:]) / denom)
    return c1, c2


def _subblock_ent(raw):
    # Four 1KB subblock entropies (last, first, std)
    n = len(raw)
    step = max(1, n // 4)
    ents = [_stats(raw[i:i + step])[1] for i in range(0, min(n, step * 4), step)]
    if not ents:
        return 0.0, 0.0, 0.0
    return ents[0], ents[-1], float(np.std(ents))


def _lexical(a, b):
    # Compute token Jaccard and boundary indentation continuity
    ta = set(TOKEN_RE.findall(a[-2048:]))
    tb = set(TOKEN_RE.findall(b[:2048]))
    union = len(ta | tb)
    jacc = float(len(ta & tb) / union) if union else 0.0

    la = a[-512:].splitlines()[-6:]
    lb = b[:512].splitlines()[:6]
    ia = [len(ln) - len(ln.lstrip(b" \t")) for ln in la if ln.strip()]
    ib = [len(ln) - len(ln.lstrip(b" \t")) for ln in lb if ln.strip()]
    idiff = min(1.0, abs(float(np.median(ia)) - float(np.median(ib))) / 16.0) if (ia and ib) else 0.5
    return jacc, idiff


def features(a, b, lang=""):
    # Extract 30 pairwise continuity features
    kind = (lang or "").lower().lstrip(".")
    is_bin = 1.0 if kind in BINARY else 0.0

    win = a[-8192:]
    pa, ha, pra, nra = _stats(win)
    pb, hb, prb, nrb = _stats(b)
    jsd, cos, chi, l1 = _dist(pa, pb)

    # Compression, n-gram, delta, autocorrelation, subblock trajectory
    a4, b4 = a[-4096:], b[:4096]
    s_tail512, s_head512 = a[-512:], b[:512]
    ncd = _ncd(a4, b4)
    seam_ncd = _ncd(s_tail512, s_head512)
    b_cos = _ngram_cos(a4, b4, 2)
    sb_cos = _ngram_cos(s_tail512, s_head512, 2)
    t_cos = _ngram_cos(a4, b4, 3)
    st_cos = _ngram_cos(s_tail512, s_head512, 3)
    d_jsd = _delta_jsd(a4, b4)
    sd_jsd = _delta_jsd(s_tail512, s_head512)

    ac1_a, ac2_a = _autocorr(a4)
    ac1_b, ac2_b = _autocorr(b4)
    _, a_last_e, a_std = _subblock_ent(a4)
    b_first_e, _, b_std = _subblock_ent(b4)

    # 256B seam stats
    tail, head = a[-256:], b[:256]
    pt, ht, _, ntail = _stats(tail)
    ph, hh, _, nhead = _stats(head)
    s_jsd, s_cos, _, _ = _dist(pt, ph)

    # Lexical and structural seam break score
    jacc, idiff = (0.0, 0.5) if is_bin > 0.5 else _lexical(a, b)
    brk = 0.0
    if any(b.startswith(sig) for sig in MAGICS):
        brk += 0.6
    if tail.endswith(b"\x00" * 16):
        brk += 0.5
    if is_bin < 0.5:
        if b"\x00" in tail:
            brk += 0.5
        try:
            (a[-16:] + b[:16]).decode("utf-8")
        except Exception:
            brk += 0.5
        if tail and head:
            c1, c2 = tail[-1], head[0]
            if not ((32 <= c1 <= 126 or c1 in (9, 10, 13)) and (32 <= c2 <= 126 or c2 in (9, 10, 13))):
                brk += 0.3
    elif abs(nhead - ntail) > 0.4:
        brk += 0.3
    brk = min(1.0, brk)

    return np.array([
        ha, hb, abs(ha - hb), pra, prb, abs(pra - prb),
        jsd, cos, chi, l1,
        ncd, seam_ncd, b_cos, sb_cos, t_cos, st_cos,
        d_jsd, sd_jsd, abs(ac1_a - ac1_b), abs(ac2_a - ac2_b), abs(a_last_e - b_first_e), abs(a_std - b_std),
        s_jsd, s_cos, abs(ht - hh), jacc, idiff, brk,
        is_bin, abs(nra - nrb)
    ], dtype=np.float32)


def stat(vec):
    # Unigram statistical baseline score
    s = (
        0.35 * (1.0 - float(vec[6]))
        + 0.25 * float(vec[7])
        + 0.25 * (1.0 - float(vec[22]))
        + 0.15 * max(0.0, 1.0 - float(vec[2]) / 8.0)
    )
    return min(1.0, max(0.0, s))


def load(path=MODEL_PATH):
    # Load cached XGBoost expert bundle
    if _CACHE["path"] == path and _CACHE["clf"] is not None:
        return _CACHE["clf"]
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            clf = pickle.load(f)
        _CACHE["path"] = path
        _CACHE["clf"] = clf
        return clf
    except Exception:
        return None


def predict(model, X):
    # Predict probabilities using dual text/bin experts or single model
    if model is None:
        return np.array([stat(v) for v in X], dtype=np.float32)
    if isinstance(model, dict) and "text" in model and "bin" in model:
        out = np.zeros(len(X), dtype=np.float32)
        bmask = X[:, 28] > 0.5
        tmask = ~bmask
        if tmask.any():
            out[tmask] = model["text"].predict_proba(X[tmask])[:, 1]
        if bmask.any():
            out[bmask] = model["bin"].predict_proba(X[bmask])[:, 1]
        return out
    return model.predict_proba(X)[:, 1]


def score(a, b, lang="", clf=None):
    # Score single cluster pair
    vec = features(a, b, lang).reshape(1, -1)
    model = clf if clf is not None else load()
    return float(predict(model, vec)[0])


def matrix(clusters, lang="", clf=None):
    # Compute N x N pairwise affinity matrix
    n = len(clusters)
    if n == 0:
        return np.zeros((0, 0), dtype=np.float32)
    rows, idx = [], []
    for i in range(n):
        for j in range(n):
            if i != j:
                rows.append(features(clusters[i], clusters[j], lang))
                idx.append((i, j))
    if not rows:
        return np.zeros((n, n), dtype=np.float32)
    X = np.vstack(rows)
    model = clf if clf is not None else load()
    preds = predict(model, X)
    mat = np.zeros((n, n), dtype=np.float32)
    for (i, j), p in zip(idx, preds):
        mat[i, j] = float(p)
    return mat


def rank(tail, cands, lang="", clf=None):
    # Rank (cid, raw) candidates with explainable features
    if not cands:
        return []
    X = np.vstack([features(tail, raw, lang) for _, raw in cands])
    model = clf if clf is not None else load()
    preds = predict(model, X)
    out = []
    for (cid, _), p, v in zip(cands, preds, X):
        out.append({
            "cluster": cid,
            "score": round(float(p), 4),
            "ncd": round(float(v[10]), 3),
            "bigram": round(float(v[12]), 3),
            "seam_jsd": round(float(v[22]), 3),
            "tokens": round(float(v[25]), 3)
        })
    out.sort(key=lambda item: item["score"], reverse=True)
    return out


def pairs(split_dir, csize=4096, cap=48, neg_ratio=2, seed=42):
    # Build labeled cluster pairs strictly within one split
    rng = random.Random(seed)
    by_ext = {}
    all_files = []

    for ext in sorted(os.listdir(split_dir)):
        edir = os.path.join(split_dir, ext)
        if not os.path.isdir(edir):
            continue
        for fn in sorted(os.listdir(edir)):
            fp = os.path.join(edir, fn)
            if not os.path.isfile(fp):
                continue
            raw = open(fp, "rb").read()
            chunks = [raw[i:i + csize] for i in range(0, len(raw), csize) if len(raw[i:i + csize]) == csize][:cap]
            if len(chunks) < 2:
                continue
            entry = {"ext": ext, "file": fn, "chunks": chunks}
            by_ext.setdefault(ext, []).append(entry)
            all_files.append(entry)

    X, y, exts, kinds = [], [], [], []
    for entry in all_files:
        ext = entry["ext"]
        chunks = entry["chunks"]
        same = [e for e in by_ext[ext] if e is not entry]
        diff = [e for e in all_files if e["ext"] != ext]

        for k in range(len(chunks) - 1):
            win = b"".join(chunks[max(0, k - 2):k + 1])
            X.append(features(win, chunks[k + 1], ext))
            y.append(1)
            exts.append(ext)
            kinds.append("pos")

            for n_idx in range(neg_ratio):
                if n_idx % 2 == 0:
                    if len(chunks) >= 4 and rng.random() < 0.45:
                        bad_idx = rng.choice([j for j in range(len(chunks)) if j not in (k, k + 1)])
                        neg = chunks[bad_idx]
                        ntype = "neg_same_file"
                    elif same:
                        neg = rng.choice(rng.choice(same)["chunks"])
                        ntype = "neg_same_ext"
                    else:
                        neg = rng.choice(rng.choice(diff)["chunks"])
                        ntype = "neg_diff_ext"
                else:
                    if diff:
                        neg = rng.choice(rng.choice(diff)["chunks"])
                        ntype = "neg_diff_ext"
                    else:
                        neg = rng.choice(rng.choice(same)["chunks"])
                        ntype = "neg_same_ext"
                X.append(features(win, neg, ext))
                y.append(0)
                exts.append(ext)
                kinds.append(ntype)

    return np.vstack(X), np.array(y, dtype=np.int32), exts, kinds, by_ext, all_files


def evaluate(probs, y, threshold=0.5):
    # Summarize binary classification metrics
    pred = (probs >= threshold).astype(np.int32)
    prec, rec, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    cm = confusion_matrix(y, pred)
    acc = float((pred == y).mean())
    return {
        "accuracy": round(acc, 4),
        "roc_auc": round(float(roc_auc_score(y, probs)), 4),
        "pr_auc": round(float(average_precision_score(y, probs)), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1": round(float(f1), 4),
        "confusion_matrix": cm.tolist()
    }


def ranking(models, by_ext, all_files, queries=400, pool_size=20, seed=42):
    # Compare Top-K retrieval metrics across multiple models on identical queries
    rng = random.Random(seed + 99)
    valid_q = [(e, k) for e in all_files for k in range(len(e["chunks"]) - 1)]
    rng.shuffle(valid_q)
    sample_q = valid_q[:min(queries, len(valid_q))]

    ranks = {name: [] for name in models}
    for entry, k in sample_q:
        ext = entry["ext"]
        chunks = entry["chunks"]
        win = b"".join(chunks[max(0, k - 2):k + 1])
        same = [e for e in by_ext[ext] if e is not entry]
        diff = [e for e in all_files if e["ext"] != ext]

        cands = [(0, chunks[k + 1])]
        half = pool_size // 2
        for j in range(1, half + 1):
            if same:
                cands.append((j, rng.choice(rng.choice(same)["chunks"])))
        for j in range(half + 1, pool_size + 1):
            if diff:
                cands.append((j, rng.choice(rng.choice(diff)["chunks"])))

        Xc = np.vstack([features(win, raw, ext) for _, raw in cands])
        for name, fn in models.items():
            ps = fn(Xc)
            order = np.argsort(-ps)
            ranks[name].append(int(np.where(order == 0)[0][0]) + 1)

    out = {}
    for name, rlist in ranks.items():
        arr = np.array(rlist, dtype=np.float64)
        out[name] = {
            "recall@1": round(float((arr <= 1).mean()), 4),
            "recall@3": round(float((arr <= 3).mean()), 4),
            "recall@5": round(float((arr <= 5).mean()), 4),
            "recall@8": round(float((arr <= 8).mean()), 4),
            "mrr": round(float((1.0 / arr).mean()), 4)
        }
    return out
