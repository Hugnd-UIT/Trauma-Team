import os
import sys
import numpy as np
from sklearn.metrics import f1_score

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import eval as ev


def tune(probs, y):
    # Tune F1 threshold
    best_thr, best_f1 = 0.5, 0.0

    for thr in np.linspace(0.05, 0.90, 35):
        s = float(f1_score(y, (probs >= thr).astype(np.int32), zero_division=0))
        if s > best_f1:
            best_f1, best_thr = s, float(round(thr, 3))

    return best_thr


def run(data_root=ev.DATA_ROOT, seed=42):
    # Load trained models
    fitted = ev.load_all()
    if not fitted:
        print("[!] No trained models found. Run model/train.py first.")
        sys.exit(1)

    vdir = os.path.join(data_root, "valid")
    X_va, y_va, _, _, by_ext, all_files = ev.pairs(vdir, cap=48, seed=seed + 1)

    models = {
        "ncd": lambda X: np.clip(1.0 - X[:, 10], 0.0, 1.0),
        "unigram": lambda X: np.array([ev.stat(v) for v in X], dtype=np.float32),
    }

    for name, obj in fitted.items():
        models[name] = (lambda X, m=obj: ev.predict(m, X))

    # Tune and evaluate
    thrs = {name: tune(fn(X_va), y_va) for name, fn in models.items()}
    rk = ev.ranking(models, by_ext, all_files, seed=seed + 1)

    out = {"samples": int(len(y_va)), "thresholds": thrs, "models": {}}
    print(f"=== VALID REPORT | n={len(y_va)} ===")

    for name, fn in models.items():
        m = {
            **ev.evaluate(fn(X_va), y_va, threshold=thrs[name]),
            "threshold": thrs[name],
            "ranking": rk[name]
        }
        out["models"][name] = m
        print(
            f"  {name:15s} | Thr={thrs[name]:.3f} | Acc={m['accuracy']:.4f} AUC={m['roc_auc']:.4f} "
            f"PR={m['pr_auc']:.4f} F1={m['f1']:.4f} | R@1={rk[name]['recall@1']:.4f} "
            f"R@8={rk[name]['recall@8']:.4f} MRR={rk[name]['mrr']:.4f}"
        )

    return out


if __name__ == "__main__":
    run()