import os
import sys
import time
import pickle
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from xgboost import XGBClassifier

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import eval as ev


def device():
    # Probe CUDA device
    try:
        probe = XGBClassifier(n_estimators=1, tree_method="hist", device="cuda")
        probe.fit(np.zeros((4, 2), dtype=np.float32), np.array([0, 1, 0, 1], dtype=np.int32))
        return "cuda"
    except Exception:
        return "cpu"


def fit_logreg(X_tr, y_tr, X_va, y_va, dev, seed):
    # Train Logistic Regression
    clf = make_pipeline(
        StandardScaler(),
        LogisticRegression(C=1.0, max_iter=1000, random_state=seed)
    )
    clf.fit(X_tr, y_tr)

    return clf


def fit_mlp(X_tr, y_tr, X_va, y_va, dev, seed):
    # Train MLP classifier
    clf = make_pipeline(
        StandardScaler(),
        MLPClassifier(
            hidden_layer_sizes=(128, 64),
            alpha=1e-3,
            max_iter=200,
            early_stopping=True,
            n_iter_no_change=15,
            random_state=seed
        )
    )
    clf.fit(X_tr, y_tr)

    return clf


def fit_rf(X_tr, y_tr, X_va, y_va, dev, seed):
    # Train Random Forest
    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=16,
        min_samples_leaf=2,
        random_state=seed,
        n_jobs=-1
    )
    clf.fit(X_tr, y_tr)

    return clf


def fit_histgbm(X_tr, y_tr, X_va, y_va, dev, seed):
    # Train HistGBM model
    clf = HistGradientBoostingClassifier(
        max_iter=1200,
        max_depth=7,
        min_samples_leaf=10,
        learning_rate=0.04,
        l2_regularization=2.0,
        early_stopping=True,
        validation_fraction=0.15,
        n_iter_no_change=50,
        random_state=seed
    )
    clf.fit(X_tr, y_tr)

    return clf


def fit_xgboost(X_tr, y_tr, X_va, y_va, dev, seed):
    # Train XGBoost model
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


def fit_dual(builder, X_tr, y_tr, X_va, y_va, dev, seed):
    # Train dual experts
    tb_tr = X_tr[:, 28] > 0.5
    tb_va = X_va[:, 28] > 0.5

    m_text = builder(X_tr[~tb_tr], y_tr[~tb_tr], X_va[~tb_va], y_va[~tb_va], dev, seed)
    m_bin = builder(X_tr[tb_tr], y_tr[tb_tr], X_va[tb_va], y_va[tb_va], dev, seed)

    return {"text": m_text, "bin": m_bin}


def save(obj, folder, name):
    # Save model pickle
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"{name}.pkl")

    with open(path, "wb") as f:
        pickle.dump(obj, f)

    return path, os.path.getsize(path) / 1024


def run(data_root=ev.DATA_ROOT, seed=42):
    # Build dataset splits
    t0 = time.monotonic()
    dev = device()
    print(f"[+] Device: {dev.upper()}", flush=True)

    print("[+] Building train pairs...", flush=True)
    X_tr, y_tr, _, _, _, _ = ev.pairs(os.path.join(data_root, "train"), cap=96, seed=seed)
    print(f"    train: {len(y_tr)} pairs | pos={int(y_tr.sum())} neg={int(len(y_tr) - y_tr.sum())}", flush=True)

    print("[+] Building valid pairs...", flush=True)
    X_va, y_va, _, _, _, _ = ev.pairs(os.path.join(data_root, "valid"), cap=48, seed=seed + 1)
    print(f"    valid: {len(y_va)} pairs | pos={int(y_va.sum())} neg={int(len(y_va) - y_va.sum())}", flush=True)

    # Train all families
    builders = [
        ("logreg", fit_logreg),
        ("mlp", fit_mlp),
        ("rf", fit_rf),
        ("histgbm", fit_histgbm),
        ("xgboost", fit_xgboost),
    ]

    trained = {}
    for name, fn in builders:
        t_s = time.monotonic()

        m_single = fn(X_tr, y_tr, X_va, y_va, dev, seed)
        m_dual = fit_dual(fn, X_tr, y_tr, X_va, y_va, dev, seed)

        _, kb_s = save(m_single, ev.SINGLE_DIR, name)
        _, kb_d = save(m_dual, ev.DUAL_DIR, name)

        trained[f"{name}_single"] = m_single
        trained[f"{name}_dual"] = m_dual

        print(
            f"[+] Trained {name:8s} | single={kb_s:7.1f} KB | dual={kb_d:7.1f} KB | {time.monotonic() - t_s:.2f}s",
            flush=True
        )

    print(f"\n[+] All 10 models saved -> single/ and dual/ | total={time.monotonic() - t0:.1f}s", flush=True)
    return trained


if __name__ == "__main__":
    run()