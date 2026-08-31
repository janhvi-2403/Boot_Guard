# BootGuard

BootGuard monitors boot-integrity events on BOSS Linux and combines deterministic
integrity rules with contextual behavioral analysis. Phase 3 adds a lightweight,
CPU-only Isolation Forest layer; it consumes the existing Phase 2 event features,
never raw paths or log messages.

## Phase 3 ML workflow

`python3 security_analyzer_new.py train-model` trains from real normalized
BootGuard observations in `events.jsonl`. The persisted model and metadata are
`/var/lib/bootguard/bootguard_anomaly_model.joblib` and
`/var/lib/bootguard/ml_model_metadata.json`. The metadata stores the versioned
29-feature schema and its exact ordering. Training refuses fewer than 10 real
observations; synthetic unit-test data is never used for production training.

Use `model-info` to inspect model status. `analyze` and `report` remain fully
functional with `ML status: UNAVAILABLE` if no compatible model exists. ML adds
bounded evidence to the existing rule score; it does not replace integrity rules.
An anomaly is unusual relative to observed behavior, not proof of malware.

The model is CPU-only and uses `numpy`, `scikit-learn`, and `joblib`. Scores are
0-100 anomaly-distance indicators, not probabilities of attack. BootGuard does
not provide hardware-rooted trust, automatic remediation, or a malware verdict.
