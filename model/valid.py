import os
import sys
import numpy as np
from sklearn.metrics import f1_score

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import eval as ev


def run(data_root=ev.DATA_ROOT, model_path=ev.MODEL_PATH, seed=42):
    # Tune decision threshold on validation split
    clf = ev.load(model_path)
    if clf is None:
        print(f"[!] Model not found: {model_path}. Run model/train.py first.")
        sys.exit(1)

    vdir = os.path.join(data_root, "valid")
    X_va, y_va, _, _, by_ext, all_files = ev.pairs(vdir, seed=seed + 1)
    probs = ev.predict(clf, X_va)

    best_thr, best_f1 = 0.5, 0.0
    for thr in np.linspace(0.20, 0.80, 25):
        s = float(f1_score(y_va, (probs >= thr).astype(np.int32), zero_division=0))
        if s > best_f1:
            best_f1, best_thr = s, float(round(thr, 3))

    models = {
        "ncd": lambda X: np.clip(1.0 - X[:, 10], 0.0, 1.0),
        "unigram": lambda X: np.array([ev.stat(v) for v in X], dtype=np.float32),
        "xgboost": lambda X: ev.predict(clf, X)
    }
    rk = ev.ranking(models, by_ext, all_files, seed=seed + 1)

    out = {"samples": int(len(y_va)), "best_threshold": best_thr}
    print("=== VALIDATION REPORT (data/valid) ===")
    print(f"Samples: {len(y_va)} | Best XGBoost threshold: {best_thr}")
    for name, fn in models.items():
        thr = best_thr if name == "xgboost" else 0.5
        m = {**ev.evaluate(fn(X_va), y_va, threshold=thr), "ranking": rk[name]}
        out[name] = m
        print(f"  {name:10s} | Acc={m['accuracy']:.4f} ROC-AUC={m['roc_auc']:.4f} PR-AUC={m['pr_auc']:.4f} "
              f"F1={m['f1']:.4f} (P={m['precision']:.4f} R={m['recall']:.4f}) | "
              f"R@1={rk[name]['recall@1']:.4f} R@5={rk[name]['recall@5']:.4f} MRR={rk[name]['mrr']:.4f}")
    return out


if __name__ == "__main__":
    run()
