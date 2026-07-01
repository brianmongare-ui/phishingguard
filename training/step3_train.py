import os, json
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

DATA_CSV      = "data/features.csv"
MODEL_OUT     = "data/model.joblib"
SCALER_OUT    = "data/scaler.joblib"
THRESHOLD_OUT = "data/threshold.json"

def main():
    df = pd.read_csv(DATA_CSV)
    # Automatically use all numeric columns except url
    FEATURE_COLS = [c for c in df.columns if c != "url"]
    df = df.dropna(subset=FEATURE_COLS)
    print(f"Training rows: {len(df)}")
    print(f"Features ({len(FEATURE_COLS)}): {FEATURE_COLS}")

    X = df[FEATURE_COLS].values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=100,
        max_samples="auto",
        contamination=0.05,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_scaled)
    print("Model trained.")

    joblib.dump(model,  MODEL_OUT)
    joblib.dump(scaler, SCALER_OUT)
    print(f"Saved model  -> {MODEL_OUT}")
    print(f"Saved scaler -> {SCALER_OUT}")

    scores = model.score_samples(X_scaled)
    tau    = float(np.percentile(scores, 5))
    print(f"Threshold tau = {tau:.4f}")
    print(f"  Legit scores (mean +- std): {scores.mean():.4f} +- {scores.std():.4f}")
    print(f"  Flagged at tau: {(scores < tau).mean()*100:.1f}% of training set")

    meta = {
        "threshold":       tau,
        "feature_cols":    FEATURE_COLS,
        "n_estimators":    model.n_estimators,
        "n_train_samples": int(X.shape[0]),
        "score_mean":      float(scores.mean()),
        "score_std":       float(scores.std()),
    }
    with open(THRESHOLD_OUT, "w") as f:
        json.dump(meta, f, indent=2)
    print(f"Saved threshold -> {THRESHOLD_OUT}")
    print("\n✓ Phase 3 complete. Next: run step4_convert.py")

if __name__ == "__main__":
    main()
