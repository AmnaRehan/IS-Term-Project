import argparse
from pathlib import Path
from urllib.parse import urlparse

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score, RocCurveDisplay)
from sklearn.model_selection import (GridSearchCV, GroupShuffleSplit, StratifiedKFold,
                                     cross_val_score, train_test_split)
from sklearn.tree import DecisionTreeClassifier

from features import FEATURE_NAMES, extract_features, normalize_url, to_origin

OUT = Path("outputs")


def load_data(csv_path: str) -> pd.DataFrame:
    p = Path(csv_path)
    if p.exists():
        return pd.read_csv(p)[["URL", "label"]]
    from ucimlrepo import fetch_ucirepo  # needs internet once
    d = fetch_ucirepo(id=967)
    df = pd.concat([d.data.features[["URL"]], d.data.targets[["label"]]], axis=1)
    p.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(p, index=False)
    return df


def hostname(u: str) -> str:
    try:
        return urlparse(normalize_url(u)).hostname or ""
    except ValueError:
        return ""


def split(X, y, groups, mode, seed):
    if mode == "domain":
        gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
        tr, te = next(gss.split(X, y, groups))
        return X.iloc[tr], X.iloc[te], y[tr], y[te], groups[tr]
    X_tr, X_te, y_tr, y_te, g_tr, _ = train_test_split(
        X, y, groups, test_size=0.2, stratify=y, random_state=seed)
    return X_tr, X_te, y_tr, y_te, g_tr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="data/phishing_urls.csv")
    ap.add_argument("--phish-label", type=int, default=0, help="label value meaning phishing")
    ap.add_argument("--split", choices=["domain", "random"], default="domain")
    ap.add_argument("--max-rows", type=int, default=None)
    ap.add_argument("--no-tune", action="store_true", help="skip GridSearchCV (faster)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--origin-only", action="store_true",
                    help="train on the registered domain only (removes path/scheme shortcuts)")
    a = ap.parse_args()
    OUT.mkdir(exist_ok=True)

    df = load_data(a.csv).dropna().drop_duplicates(subset="URL")
    if a.max_rows:
        df = df.sample(min(a.max_rows, len(df)), random_state=a.seed)
    df = df.reset_index(drop=True)
    y = (df["label"] == a.phish_label).astype(int).values  # 1 = phishing
    groups = df["URL"].map(hostname).values
    print(f"{len(df)} unique URLs | phishing share: {y.mean():.2%} | split: {a.split}")
    print("Sanity check - sample phishing URLs:\n", df[y == 1]["URL"].head(3).to_string())

    urls = df["URL"].map(to_origin) if a.origin_only else df["URL"]
    X = pd.DataFrame([extract_features(u) for u in urls], columns=FEATURE_NAMES)
    X_tr, X_te, y_tr, y_te, _ = split(X, y, groups, a.split, a.seed)

    cv = StratifiedKFold(5, shuffle=True, random_state=a.seed)
    models = {
        "Decision Tree": (DecisionTreeClassifier(random_state=a.seed),
                          {"max_depth": [8, 12, 16, None], "min_samples_leaf": [1, 5, 20]}),
        "Random Forest": (RandomForestClassifier(n_jobs=-1, random_state=a.seed),
                          {"n_estimators": [100, 250], "max_depth": [16, None],
                           "min_samples_leaf": [1, 3]}),
    }

    rows, fitted = [], {}
    roc_ax = plt.subplots(figsize=(6, 5))[1]
    for name, (est, grid) in models.items():
        if a.no_tune:
            model = est.fit(X_tr, y_tr)
            params = {}
        else:
            gs = GridSearchCV(est, grid, scoring="f1", cv=cv, n_jobs=-1).fit(X_tr, y_tr)
            model, params = gs.best_estimator_, gs.best_params_
        cvf1 = cross_val_score(model, X_tr, y_tr, cv=cv, scoring="f1", n_jobs=-1)
        pred = model.predict(X_te)
        proba = model.predict_proba(X_te)[:, 1]
        rows.append({
            "model": name, "accuracy": accuracy_score(y_te, pred),
            "precision": precision_score(y_te, pred), "recall": recall_score(y_te, pred),
            "f1": f1_score(y_te, pred), "roc_auc": roc_auc_score(y_te, proba),
            "cv_f1_mean": cvf1.mean(), "cv_f1_std": cvf1.std(), "best_params": str(params),
        })
        fitted[name] = model
        ConfusionMatrixDisplay(confusion_matrix(y_te, pred),
                               display_labels=["Legitimate", "Phishing"]).plot(cmap="Blues")
        plt.title(f"Confusion matrix - {name}")
        plt.savefig(OUT / f"confusion_{name.replace(' ', '_').lower()}.png", dpi=150, bbox_inches="tight")
        plt.close()
        RocCurveDisplay.from_predictions(y_te, proba, name=name, ax=roc_ax)

    roc_ax.plot([0, 1], [0, 1], "k--", lw=1)
    roc_ax.set_title("ROC curves")
    roc_ax.figure.savefig(OUT / "roc_curves.png", dpi=150, bbox_inches="tight")
    plt.close("all")

    res = pd.DataFrame(rows)
    res.iloc[:, 1:-1] = res.iloc[:, 1:-1].astype(float).round(4)
    print(res.drop(columns="best_params").to_string(index=False))
    print(res[["model", "best_params"]].to_string(index=False))
    res.to_csv(OUT / "metrics.csv", index=False)

    # save BOTH models (the app lets you choose) + the best one for convenience
    for name, m in fitted.items():
        joblib.dump({"model": m, "features": FEATURE_NAMES, "name": name,
                     "origin_only": a.origin_only},
                    OUT / f"model_{name.replace(' ', '_').lower()}.joblib")
    best = res.sort_values("f1", ascending=False).iloc[0]["model"]
    print("Best model by test F1:", best)
    joblib.dump({"model": fitted[best], "features": FEATURE_NAMES, "name": best,
                 "origin_only": a.origin_only}, OUT / "phishguard_model.joblib")

    imp = pd.Series(fitted["Random Forest"].feature_importances_, index=FEATURE_NAMES).sort_values().tail(15)
    imp.plot.barh(figsize=(7, 5), title="Top 15 feature importances (Random Forest)")
    plt.savefig(OUT / "feature_importance.png", dpi=150, bbox_inches="tight")


if __name__ == "__main__":
    main()