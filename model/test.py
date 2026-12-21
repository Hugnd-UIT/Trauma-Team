import os
import sys
import time
import json
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import f1_score, roc_auc_score
from xgboost import XGBClassifier

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import eval as ev
import train as tr


def _tune(probs, y):
    # Tune optimal F1 threshold on validation set
    best_thr, best_f1 = 0.5, 0.0
    for thr in np.linspace(0.05, 0.90, 35):
        s = float(f1_score(y, (probs >= thr).astype(np.int32), zero_division=0))
        if s > best_f1:
            best_f1, best_thr = s, float(round(thr, 3))
    return best_thr


def _dual(builder, X_tr, y_tr, X_va=None, y_va=None):
    # Fit separate text and binary experts for any model family
    tb_tr = X_tr[:, 28] > 0.5
    if X_va is not None:
        tb_va = X_va[:, 28] > 0.5
        m_text = builder(X_tr[~tb_tr], y_tr[~tb_tr], X_va[~tb_va], y_va[~tb_va])
        m_bin = builder(X_tr[tb_tr], y_tr[tb_tr], X_va[tb_va], y_va[tb_va])
    else:
        m_text = builder(X_tr[~tb_tr], y_tr[~tb_tr])
        m_bin = builder(X_tr[tb_tr], y_tr[tb_tr])
    return {"text": m_text, "bin": m_bin}


def run(data_root=ev.DATA_ROOT, model_path=ev.MODEL_PATH, seed=42):
    # Single vs Dual factorial benchmark across 5 ML families + 2 classic baselines
    xgb_dual = ev.load(model_path)
    if xgb_dual is None:
        print(f"[!] Model not found: {model_path}. Run model/train.py first.")
        sys.exit(1)

    print("[+] Loading train, valid, and unseen test splits ...", flush=True)
    X_tr, y_tr, _, _, _, _ = ev.pairs(os.path.join(data_root, "train"), cap=96, seed=seed)
    X_va, y_va, _, _, _, _ = ev.pairs(os.path.join(data_root, "valid"), cap=48, seed=seed + 1)
    X_te, y_te, exts, kinds, by_ext, all_files = ev.pairs(os.path.join(data_root, "test"), cap=48, seed=seed + 2)

    dev = tr.device()
    print(f"[+] Fitting 5 model families x (Single, Dual) [XGBoost device={dev.upper()}] ...", flush=True)

    def fit_lr(X, y):
        m = make_pipeline(StandardScaler(), LogisticRegression(max_iter=500, random_state=seed))
        return m.fit(X, y)

    def fit_mlp(X, y):
        m = make_pipeline(StandardScaler(), MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=80, early_stopping=True, random_state=seed))
        return m.fit(X, y)

    def fit_rf(X, y):
        m = RandomForestClassifier(n_estimators=200, max_depth=14, random_state=seed, n_jobs=-1)
        return m.fit(X, y)

    def fit_hgb(X, y):
        m = HistGradientBoostingClassifier(max_iter=400, max_depth=7, learning_rate=0.05, l2_regularization=2.0, random_state=seed)
        return m.fit(X, y)

    def fit_xgb(X, y, Xv, yv):
        m = XGBClassifier(
            n_estimators=1200, max_depth=7, min_child_weight=3, learning_rate=0.04,
            subsample=0.85, colsample_bytree=0.85, reg_alpha=0.5, reg_lambda=2.0,
            tree_method="hist", device=dev, eval_metric="aucpr",
            early_stopping_rounds=50, random_state=seed, n_jobs=-1
        )
        m.fit(X, y, eval_set=[(Xv, yv)], verbose=False)
        m.set_params(device="cpu")
        return m

    fitted = {
        "logreg_single": fit_lr(X_tr, y_tr),
        "logreg_dual": _dual(fit_lr, X_tr, y_tr),
        "mlp_single": fit_mlp(X_tr, y_tr),
        "mlp_dual": _dual(fit_mlp, X_tr, y_tr),
        "rf_single": fit_rf(X_tr, y_tr),
        "rf_dual": _dual(fit_rf, X_tr, y_tr),
        "histgbm_single": fit_hgb(X_tr, y_tr),
        "histgbm_dual": _dual(fit_hgb, X_tr, y_tr),
        "xgboost_single": fit_xgb(X_tr, y_tr, X_va, y_va),
        "xgboost_dual": xgb_dual,
    }

    models = {
        "ncd": lambda X: np.clip(1.0 - X[:, 10], 0.0, 1.0),
        "unigram": lambda X: np.array([ev.stat(v) for v in X], dtype=np.float32),
    }
    for name, obj in fitted.items():
        models[name] = (lambda X, m=obj: ev.predict(m, X))

    # Fairly tune each model's decision threshold on data/valid
    thrs = {name: _tune(fn(X_va), y_va) for name, fn in models.items()}
    rk = ev.ranking(models, by_ext, all_files, seed=seed + 2)

    results = {}
    print(f"\n=== SINGLE vs DUAL FACTORIAL BENCHMARK (UNSEEN data/test, n={len(y_te)}) ===")
    for name, fn in models.items():
        t0 = time.monotonic()
        probs = fn(X_te)
        ms_1k = (time.monotonic() - t0) * 1000.0 * (1000.0 / len(X_te))
        m = {
            **ev.evaluate(probs, y_te, threshold=thrs[name]),
            "threshold": thrs[name],
            "ms_per_1k": round(ms_1k, 2),
            "ranking": rk[name]
        }
        results[name] = m
        print(f"  {name:15s} | Acc={m['accuracy']:.4f} AUC={m['roc_auc']:.4f} PR={m['pr_auc']:.4f} "
              f"F1={m['f1']:.4f} (P={m['precision']:.3f} R={m['recall']:.3f}) | "
              f"R@1={rk[name]['recall@1']:.4f} R@5={rk[name]['recall@5']:.4f} R@8={rk[name]['recall@8']:.4f} "
              f"MRR={rk[name]['mrr']:.4f} | {ms_1k:5.1f}ms/1k")

    # Print Single -> Dual delta per model family
    deltas = {}
    print("\nSingle -> Dual Gain by Model Family:")
    for fam in ("logreg", "mlp", "rf", "histgbm", "xgboost"):
        s, d = results[f"{fam}_single"], results[f"{fam}_dual"]
        delta = {
            "d_acc": round(d["accuracy"] - s["accuracy"], 4),
            "d_auc": round(d["roc_auc"] - s["roc_auc"], 4),
            "d_pr": round(d["pr_auc"] - s["pr_auc"], 4),
            "d_f1": round(d["f1"] - s["f1"], 4),
            "d_mrr": round(d["ranking"]["mrr"] - s["ranking"]["mrr"], 4),
        }
        deltas[fam] = delta
        print(f"  {fam:9s}: dAcc={delta['d_acc']:+.4f}  dAUC={delta['d_auc']:+.4f}  dPR={delta['d_pr']:+.4f}  "
              f"dF1={delta['d_f1']:+.4f}  dMRR={delta['d_mrr']:+.4f}")

    # Regime breakdown for proposed xgboost_dual
    ext_arr = np.array(exts)
    kind_arr = np.array(kinds)
    comp_mask = np.isin(ext_arr, list(ev.COMPRESSED))
    cross_mask = kind_arr != "neg_same_file"
    xgb_p = models["xgboost_dual"](X_te)
    ncd_p = models["ncd"](X_te)
    thr = thrs["xgboost_dual"]

    regimes = {}
    for rname, mask in [
        ("cross_file_interleaving", cross_mask),
        ("uncompressed_structured", ~comp_mask),
        ("compressed_high_entropy", comp_mask),
    ]:
        regimes[rname] = {
            "samples": int(mask.sum()),
            "ncd": ev.evaluate(ncd_p[mask], y_te[mask], threshold=thrs["ncd"]),
            "xgboost_dual": ev.evaluate(xgb_p[mask], y_te[mask], threshold=thr)
        }

    difficulty = {}
    for kname in ("pos", "neg_diff_ext", "neg_same_ext", "neg_same_file"):
        mask = kind_arr == kname
        rate = float((xgb_p[mask] >= thr).mean()) if mask.any() else 0.0
        difficulty[kname] = {"samples": int(mask.sum()), "mean_prob": round(float(xgb_p[mask].mean()), 4), "pred_pos_rate": round(rate, 4)}

    per_ext = {}
    for ext in sorted(set(exts)):
        mask = ext_arr == ext
        if len(set(y_te[mask])) == 2:
            per_ext[ext] = {
                "samples": int(mask.sum()),
                "ncd_auc": round(float(roc_auc_score(y_te[mask], ncd_p[mask])), 4),
                "xgb_auc": round(float(roc_auc_score(y_te[mask], xgb_p[mask])), 4)
            }

    imp = {}
    if isinstance(xgb_dual, dict):
        for k, sub in xgb_dual.items():
            imp[k] = {n: round(float(v), 4) for n, v in sorted(zip(ev.NAMES, sub.feature_importances_), key=lambda x: x[1], reverse=True)}

    report = {
        "model": os.path.basename(model_path),
        "features": len(ev.NAMES),
        "thresholds": thrs,
        "test": {
            "samples": int(len(y_te)),
            "models": results,
            "single_vs_dual": deltas,
            "regimes": regimes,
            "difficulty": difficulty,
            "per_ext": per_ext
        },
        "feature_importance": imp
    }
    rpath = os.path.join(ROOT, "report.json")
    with open(rpath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Saved factorial benchmark report -> {rpath}")
    return report


if __name__ == "__main__":
    run()
