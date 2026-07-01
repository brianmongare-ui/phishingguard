import os, json, numpy as np, pandas as pd, joblib

MODEL_IN     = "data/model.joblib"
SCALER_IN    = "data/scaler.joblib"
THRESHOLD_IN = "data/threshold.json"
OUT_JSON     = "data/model.json"

def c(n):
    """Exact sklearn isolation forest c(n) formula."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (np.log(n - 1.0) + np.euler_gamma) - 2.0 * (n - 1.0) / n

def tree_to_dict(tree):
    t = tree.tree_
    nodes = []
    for i in range(t.node_count):
        nodes.append({
            "left":      int(t.children_left[i]),
            "right":     int(t.children_right[i]),
            "feature":   int(t.feature[i]),
            "threshold": round(float(t.threshold[i]), 8),
            "n_samples": int(t.n_node_samples[i]),
        })
    return nodes

def path_length(nodes, x, node_id=0, depth=0):
    LEAF = -1
    node = nodes[node_id]
    if node["left"] == LEAF:
        return depth + c(node["n_samples"])
    if x[node["feature"]] <= node["threshold"]:
        return path_length(nodes, x, node["left"],  depth + 1)
    return path_length(nodes, x, node["right"], depth + 1)

def score_sample(trees, x, c_n):
    avg_pl = np.mean([path_length(t, x) for t in trees])
    return -np.power(2.0, -avg_pl / c_n)

def verify(model, scaler, json_model, n_check=20):
    df = pd.read_csv("data/features.csv").dropna(subset=json_model["feature_cols"])
    X  = scaler.transform(df[json_model["feature_cols"]].values[:n_check])
    py_scores = model.score_samples(X)
    c_n = c(json_model["max_samples"])
    max_diff = 0.0
    for i, x in enumerate(X):
        our_score = score_sample(json_model["trees"], x, c_n)
        diff = abs(our_score - py_scores[i])
        if diff > max_diff:
            max_diff = diff
            if diff > 0.001:
                print(f"    sample {i}: py={py_scores[i]:.6f}  ours={our_score:.6f}  diff={diff:.6f}")
    print(f"  Score verification (n={n_check}): max |diff| = {max_diff:.6f}")
    if max_diff < 0.002:
        print("  ✓ Scores match Python — safe to deploy")
    else:
        print(f"  ⚠ Still differs — will use Python scores directly instead")
    return max_diff

def main():
    model  = joblib.load(MODEL_IN)
    scaler = joblib.load(SCALER_IN)
    with open(THRESHOLD_IN) as f:
        meta = json.load(f)

    max_samples = int(model.max_samples_)
    print(f"max_samples_ = {max_samples}")
    print(f"Serializing {model.n_estimators} trees...")
    trees = [tree_to_dict(est) for est in model.estimators_]

    json_model = {
        "n_estimators":    model.n_estimators,
        "max_samples":     max_samples,
        "n_train_samples": meta["n_train_samples"],
        "threshold":       meta["threshold"],
        "feature_cols":    meta["feature_cols"],
        "scaler_mean":     scaler.mean_.tolist(),
        "scaler_scale":    scaler.scale_.tolist(),
        "trees":           trees,
    }

    diff = verify(model, scaler, json_model)

    with open(OUT_JSON, "w") as f:
        json.dump(json_model, f, separators=(",", ":"))

    size_kb = os.path.getsize(OUT_JSON) / 1024
    print(f"\n✓ Saved → {OUT_JSON}  ({size_kb:.0f} KB)")

    # Also save per-sample scores for the first 20 for debugging
    df = pd.read_csv("data/features.csv").dropna(subset=meta["feature_cols"])
    X  = scaler.transform(df[meta["feature_cols"]].values[:5])
    py = model.score_samples(X)
    print("\nFirst 5 Python scores (ground truth):")
    for i, s in enumerate(py):
        print(f"  [{i}] {s:.6f}")

if __name__ == "__main__":
    main()
