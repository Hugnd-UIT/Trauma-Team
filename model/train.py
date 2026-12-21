import os
import sys
import time
import pickle
import numpy as np
from xgboost import XGBClassifier

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import eval as ev


def device():
    # Probe CUDA availability
    try:
        probe = XGBClassifier(n_estimators=1, tree_method="hist", device="cuda")
        probe.fit(np.zeros((4, 2), dtype=np.float32), np.array([0, 1, 0, 1], dtype=np.int32))
        return "cuda"
    except Exception:
        return "cpu"


def _fit_expert(X_tr, y_tr, X_va, y_va, dev, seed):
    # Train single specialized XGBoost expert
    clf = XGBClassifier(
        n_estimators=1200,
        max_depth=7,
        min_child_weight=3,
        learning_rate=0.04,
        subsample=0.85,
        colsample_bytree=0.85,
        reg_alpha=0.5,
        reg_lambda=2.0,
        scale_pos_weight=1.0,
        tree_method="hist",
        device=dev,
        eval_metric="aucpr",
        early_stopping_rounds=50,
        random_state=seed,
        n_jobs=-1
    )
    clf.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], verbose=False)
    clf.set_params(device="cpu")
    return clf


def run(data_root=ev.DATA_ROOT, out_path=ev.MODEL_PATH, seed=42):
    # Build expanded training pairs and standard validation pairs
    t0 = time.monotonic()
    dev = device()
    print(f"[+] Device: {dev.upper()}", flush=True)
    print("[+] Building training pairs from data/train (cap=96) ...", flush=True)
    X_tr, y_tr, _, _, _, _ = ev.pairs(os.path.join(data_root, "train"), cap=96, seed=seed)
    print(f"    train: {len(y_tr)} pairs ({int(y_tr.sum())} pos, {int(len(y_tr) - y_tr.sum())} neg)", flush=True)

    print("[+] Building validation pairs from data/valid (cap=48) ...", flush=True)
    X_va, y_va, _, _, _, _ = ev.pairs(os.path.join(data_root, "valid"), cap=48, seed=seed + 1)
    print(f"    valid: {len(y_va)} pairs ({int(y_va.sum())} pos, {int(len(y_va) - y_va.sum())} neg)", flush=True)

    # Train dual specialized experts (text/code vs binary)
    t_fit = time.monotonic()
    tb_tr, tb_va = X_tr[:, 28] > 0.5, X_va[:, 28] > 0.5
    print(f"[+] Training Text/Code expert ({int((~tb_tr).sum())} pairs) on {dev.upper()} ...", flush=True)
    clf_text = _fit_expert(X_tr[~tb_tr], y_tr[~tb_tr], X_va[~tb_va], y_va[~tb_va], dev, seed)
    print(f"[+] Training Binary expert    ({int(tb_tr.sum())} pairs) on {dev.upper()} ...", flush=True)
    clf_bin = _fit_expert(X_tr[tb_tr], y_tr[tb_tr], X_va[tb_va], y_va[tb_va], dev, seed)
    fit_s = time.monotonic() - t_fit

    bundle = {"text": clf_text, "bin": clf_bin}
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        pickle.dump(bundle, f)

    size_kb = os.path.getsize(out_path) / 1024
    print(f"[+] Saved -> {out_path} ({size_kb:.1f} KB, iters=text:{clf_text.best_iteration}/bin:{clf_bin.best_iteration}, fit={fit_s:.2f}s, total={time.monotonic() - t0:.1f}s)", flush=True)

    for label, m in (("Text/Code", clf_text), ("Binary", clf_bin)):
        imp = sorted(zip(ev.NAMES, m.feature_importances_), key=lambda x: x[1], reverse=True)
        print(f"\nTop 6 {label} Feature Importances:", flush=True)
        for name, val in imp[:6]:
            print(f"  {name:18s}: {val:.4f}", flush=True)

    return bundle


if __name__ == "__main__":
    run()
