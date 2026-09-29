import argparse
import pickle
from pathlib import Path

from sklearn.ensemble import IsolationForest

from ml.data_io import load_events
from ml.features import FEATURE_COLUMNS, build_features


def train(input_path: Path, output_path: Path, contamination: float, random_state: int) -> dict:
    events = load_events(input_path)
    if len(events) < 10:
        raise ValueError("At least 10 log records are required to train the model")
    features = build_features(events)
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(features)
    bundle = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "training_records": len(events),
        "contamination": contamination,
        "version": 1,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as stream:
        pickle.dump(bundle, stream)
    return bundle


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberGuardian Isolation Forest")
    parser.add_argument("input", type=Path, help="Training log file (.csv or .json)")
    parser.add_argument("--output", type=Path, default=Path("ml/model.pkl"))
    parser.add_argument("--contamination", type=float, default=0.05)
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()
    if not 0.0 < args.contamination <= 0.5:
        parser.error("--contamination must be greater than 0 and at most 0.5")
    bundle = train(args.input, args.output, args.contamination, args.random_state)
    print(f"Trained on {bundle['training_records']} records; model saved to {args.output}")


if __name__ == "__main__":
    main()
