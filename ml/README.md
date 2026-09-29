# Isolation Forest module

This module trains an Isolation Forest over numeric features derived from log records and predicts anomalous records. Training reads CSV or JSON event data. The estimator artifact is created locally as `ml/model.pkl` and should be retrained when feature engineering changes. Do not load pickle artifacts from untrusted sources.

## Train

From the repository root, install the backend dependencies (`pip install -e backend`) and run:

```bash
python -m ml.train_model path/to/training-logs.json --output ml/model.pkl --contamination 0.05
```

At least 10 records are required. `contamination` is the expected fraction of outliers, not a calibrated threat probability.

## Detect

```bash
python -m ml.detect_anomaly path/to/logs.csv --model ml/model.pkl
```

Output includes each row index, the Isolation Forest anomaly decision, and its raw anomaly score (`-decision_function`; higher means more unusual). This score is not the platform's 0–100 risk score. The risk engine combines detections with explicit threat factors in its own module.

Feature vectors currently use event time, failed-authentication/sensitive/privileged-action indicators, within-batch user and IP frequencies, and location presence. These are initial project features and should be validated against representative data before operational use.
