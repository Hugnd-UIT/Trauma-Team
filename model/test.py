import os
import sys
import time
import json
import numpy as np
from sklearn.metrics import f1_score, roc_auc_score, average_precision_score
from scipy.stats import binomtest

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import eval as ev
import valid as va


def run(data_root=ev.DATA_ROOT, seed=42):
    # Load trained models
    fitted = ev.load_all()
    if not fitted:
        print("[!] No trained models found in single/ or dual/. Run model/train.py first.")
        sys.exit(1)

    print("[+] Loading valid and test splits...", flush=True)
    X_va, y_va, _, _, _, _ = ev.pairs(os.path.join(data_root, "valid"), cap=48, seed=seed + 1)
    X_te, y_te, exts, kinds, by_ext, all_files = ev.pairs(os.path.join(data_root, "test"), cap=48, seed=seed + 2)

    models = {
        "ncd": lambda X: np.clip(1.0 - X[:, 10], 0.0, 1.0),
        "unigram": lambda X: np.array([ev.stat(v) for v in X], dtype=np.float32),
    }

    for name, obj in fitted.items():
        models[name] = (lambda X, m=obj: ev.predict(m, X))

    # Tune thresholds on valid
    thrs = {name: va.tune(fn(X_va), y_va) for name, fn in models.items()}
    rk = ev.ranking(models, by_ext, all_files, seed=seed + 2)

    # Evaluate all models
    results = {}
    probs_map = {}
    print(f"\n=== TEST REPORT | n={len(y_te)} ===")

    for name, fn in models.items():
        t0 = time.monotonic()
        probs = fn(X_te)
        ms_1k = (time.monotonic() - t0) * 1000.0 * (1000.0 / len(X_te))
        probs_map[name] = probs

        m = {
            **ev.evaluate(probs, y_te, threshold=thrs[name]),
            "threshold": thrs[name],
            "ms_per_1k": round(ms_1k, 2),
            "ranking": rk[name]
        }
        results[name] = m

        print(
            f"  {name:15s} | Acc={m['accuracy']:.4f} AUC={m['roc_auc']:.4f} PR={m['pr_auc']:.4f} "
            f"F1={m['f1']:.4f} P={m['precision']:.3f} R={m['recall']:.3f} | "
            f"R@1={rk[name]['recall@1']:.4f} R@5={rk[name]['recall@5']:.4f} R@8={rk[name]['recall@8']:.4f} "
            f"MRR={rk[name]['mrr']:.4f} | {ms_1k:5.1f}ms/1k"
        )

    # Single to Dual gain
    deltas = {}
    print("\n=== SINGLE TO DUAL GAIN ===")

    for fam in ev.FAMILIES:
        sk, dk = f"{fam}_single", f"{fam}_dual"
        if sk not in results or dk not in results:
            continue

        s, d = results[sk], results[dk]
        delta = {
            "d_acc": round(d["accuracy"] - s["accuracy"], 4),
            "d_auc": round(d["roc_auc"] - s["roc_auc"], 4),
            "d_pr": round(d["pr_auc"] - s["pr_auc"], 4),
            "d_f1": round(d["f1"] - s["f1"], 4),
            "d_mrr": round(d["ranking"]["mrr"] - s["ranking"]["mrr"], 4),
        }
        deltas[fam] = delta

        print(
            f"  {fam:9s}: dAcc={delta['d_acc']:+.4f}  dAUC={delta['d_auc']:+.4f}  "
            f"dPR={delta['d_pr']:+.4f}  dF1={delta['d_f1']:+.4f}  dMRR={delta['d_mrr']:+.4f}"
        )

    # Regime breakdown across all models
    ext_arr = np.array(exts)
    kind_arr = np.array(kinds)
    comp_mask = np.isin(ext_arr, list(ev.COMPRESSED))
    cross_mask = kind_arr != "neg_same_file"

    regimes = {}
    for rname, mask in [
        ("cross_file_interleaving", cross_mask),
        ("uncompressed_structured", ~comp_mask),
        ("compressed_high_entropy", comp_mask),
    ]:
        regimes[rname] = {"samples": int(mask.sum())}
        for name in models:
            regimes[rname][name] = ev.evaluate(probs_map[name][mask], y_te[mask], threshold=thrs[name])

    # Difficulty breakdown across all models
    difficulty = {}
    for kname in ("pos", "neg_diff_ext", "neg_same_ext", "neg_same_file"):
        mask = kind_arr == kname
        difficulty[kname] = {"samples": int(mask.sum())}
        for name in models:
            p = probs_map[name][mask]
            rate = float((p >= thrs[name]).mean()) if mask.any() else 0.0
            difficulty[kname][name] = {"mean_prob": round(float(p.mean()), 4), "pred_pos_rate": round(rate, 4)}

    # Per-extension AUC across all models
    per_ext = {}
    for ext in sorted(set(exts)):
        mask = ext_arr == ext
        if len(set(y_te[mask])) == 2:
            row = {"samples": int(mask.sum())}
            for name in models:
                row[name] = round(float(roc_auc_score(y_te[mask], probs_map[name][mask])), 4)
            per_ext[ext] = row

    # Bootstrap CI for all models
    rng_b = np.random.default_rng(seed)
    n_te = len(y_te)
    boot_idxs = [rng_b.integers(0, n_te, size=n_te) for _ in range(1000)]

    ci95 = {}
    for name in models:
        ba, bp, bf = [], [], []
        pm = probs_map[name]
        tm = thrs[name]

        for idx in boot_idxs:
            yb, pb = y_te[idx], pm[idx]
            if len(np.unique(yb)) < 2:
                continue
            ba.append(float(roc_auc_score(yb, pb)))
            bp.append(float(average_precision_score(yb, pb)))
            bf.append(float(f1_score(yb, (pb >= tm).astype(np.int32), zero_division=0)))

        ci95[name] = {
            "roc_auc": [round(float(np.percentile(ba, 2.5)), 4), round(float(np.percentile(ba, 97.5)), 4)],
            "pr_auc": [round(float(np.percentile(bp, 2.5)), 4), round(float(np.percentile(bp, 97.5)), 4)],
            "f1": [round(float(np.percentile(bf, 2.5)), 4), round(float(np.percentile(bf, 97.5)), 4)],
        }

    # Pairwise McNemar vs best model
    best_name = max(models.keys(), key=lambda k: (results[k]["roc_auc"], results[k]["pr_auc"]))
    print(f"\n[+] Best model by ROC-AUC/PR-AUC: {best_name}", flush=True)

    mcnemar_vs_best = {}
    ca_best = (probs_map[best_name] >= thrs[best_name]) == y_te
    for name in models:
        if name == best_name:
            continue
        cb = (probs_map[name] >= thrs[name]) == y_te
        b = int((ca_best & ~cb).sum())
        c = int((~ca_best & cb).sum())
        p = float(binomtest(b, b + c, 0.5).pvalue) if (b + c) > 0 else 1.0
        mcnemar_vs_best[name] = {"wins": b, "losses": c, "p_value": p}

    # Feature importance for tree models
    imp = {}
    for name, obj in fitted.items():
        if isinstance(obj, dict) and hasattr(obj["text"], "feature_importances_"):
            imp[name] = {
                k: {
                    fn: round(float(v), 4)
                    for fn, v in sorted(zip(ev.NAMES, sub.feature_importances_), key=lambda x: x[1], reverse=True)
                }
                for k, sub in obj.items()
            }

    # Save report
    report = {
        "best_model": best_name,
        "features": len(ev.NAMES),
        "thresholds": thrs,
        "test": {
            "samples": int(len(y_te)),
            "models": results,
            "single_vs_dual": deltas,
            "regimes": regimes,
            "difficulty": difficulty,
            "per_ext": per_ext,
            "bootstrap_ci95": ci95,
            "mcnemar_vs_best": mcnemar_vs_best,
        },
        "feature_importance": imp
    }

    rpath = os.path.join(ROOT, "report.json")
    with open(rpath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\n[+] Saved report -> {rpath}")
    return report


if __name__ == "__main__":
    run()