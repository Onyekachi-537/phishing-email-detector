"""Train and evaluate the phishing detector.

Reads ../data/emails.csv, cross-validates Logistic Regression and Random
Forest, evaluates the best on a held-out test set, and saves artifacts to
../models/.
"""
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from features import NUMERIC_FEATURES, build_frame

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "emails.csv"
MODELS = ROOT / "models"
SEED = 42


def make_pipeline(clf, scale: bool) -> Pipeline:
    num = StandardScaler() if scale else "passthrough"
    pre = ColumnTransformer([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2,
                                  max_features=5000, sublinear_tf=True), "text"),
        ("num", num, NUMERIC_FEATURES),
    ])
    return Pipeline([("pre", pre), ("clf", clf)])


def main():
    df = pd.read_csv(DATA).fillna("")
    X = build_frame(df)
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=SEED)

    candidates = {
        "logistic_regression": make_pipeline(
            LogisticRegression(max_iter=2000, random_state=SEED), scale=True),
        "random_forest": make_pipeline(
            RandomForestClassifier(n_estimators=300, random_state=SEED,
                                   n_jobs=-1), scale=False),
    }

    print("=== Cross-validation (5-fold, ROC AUC) ===")
    cv = StratifiedKFold(5, shuffle=True, random_state=SEED)
    scores = {}
    for name, pipe in candidates.items():
        s = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="roc_auc")
        scores[name] = s.mean()
        print(f"{name}: mean AUC = {s.mean():.4f} (+/- {s.std():.4f})")

    best = max(scores, key=scores.get)
    print(f"\nBest model: {best} (CV AUC={scores[best]:.4f}) -- "
          f"fitting on full training set")
    model = candidates[best].fit(X_train, y_train)

    pred = model.predict(X_test)
    proba = model.predict_proba(X_test)[:, 1]
    print("\n=== Held-out test set performance ===")
    print(classification_report(y_test, pred, target_names=["legit", "phishing"]))
    print("Confusion matrix (rows=true, cols=pred) [legit, phishing]:")
    print(confusion_matrix(y_test, pred))
    print(f"ROC AUC: {roc_auc_score(y_test, proba):.4f}")

    # Interpretability: logistic fit on the engineered features only
    print("\n=== Engineered feature signal (from a quick logistic fit "
          "for interpretability) ===")
    scaler = StandardScaler().fit(X_train[NUMERIC_FEATURES])
    lr = LogisticRegression(max_iter=2000, random_state=SEED).fit(
        scaler.transform(X_train[NUMERIC_FEATURES]), y_train)
    coefs = sorted(zip(NUMERIC_FEATURES, lr.coef_[0]),
                   key=lambda t: -abs(t[1]))
    for name, c in coefs:
        print(f"  {name:<32}coef={c:+.3f}")

    MODELS.mkdir(exist_ok=True)
    joblib.dump(model, MODELS / "phishing_model.joblib")
    print("\nSaved model artifacts to ../models/")


if __name__ == "__main__":
    main()
