import argparse
import json
import pickle
from pathlib import Path
from typing import Any

from ml.data_io import load_events
from ml.features import build_features


def detect(events: list[dict[str, Any]], model_path: Path) -> list[dict[str, Any]]:
    if not model_path.is_file():
        raise FileNotFoundError(f"Model artifact not found: {model_path}. Train it with ml.train_model first.")
    with model_path.open("rb") as stream:
        bundle = pickle.load(stream)
    features = build_features(events)
    expected = bundle["feature_columns"]
    if list(features.columns) != expected:
        raise ValueError("Model feature columns do not match the inference feature builder")
    predictions = bundle["model"].predict(features)
    anomaly_scores = -bundle["model"].decision_function(features)
    return [
        {"index": index, "is_anomaly": bool(prediction == -1), "anomaly_score": float(score)}
        for index, (prediction, score) in enumerate(zip(predictions, anomaly_scores, strict=True))
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect anomalous CyberGuardian log events")
    parser.add_argument("input", type=Path, help="Input log file (.csv or .json)")
    parser.add_argument("--model", type=Path, default=Path("ml/model.pkl"))
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()
    results = detect(load_events(args.input), args.model)
    rendered = json.dumps(results, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
