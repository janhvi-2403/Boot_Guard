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

## Dashboard, API, and deployment

## Canonical runtime data and incident worker

Current runtime evidence is kept under `/var/lib/bootguard/{baseline,incidents,reports,timeline,models,state}`; raw append-only events remain under `/var/log/bootguard`. The checked-in `reports/` artifacts are legacy and are not read by the current agent.

`src/incident_pipeline.py` is the worker between raw monitoring and the UI. It enriches each event with bounded operating-system evidence, creates auditable incidents, and atomically refreshes the report, timeline, trust, and capability artifacts. Enable `bootguard-refresh.path` and `bootguard-refresh.timer` alongside the monitor service on BOSS Linux.

BootGuard observes real `/boot` activity, verifies SHA-256 values against a baseline, records deterministic risk evidence, and adds contextual/ML anomaly evidence without replacing the integrity verdict.

```text
BOSS Linux
    │
    ├── /boot monitoring + SHA-256 integrity
    ├── Secure Boot / TPM / IMA capability observation
    └── systemd / journald / APT / DPKG context
    │
    ▼
BootGuard Monitor → Feature Engine
    ├── Deterministic Risk Engine
    ├── ML Anomaly Detector
    └── Explainability
    │
    ▼
Timeline + Trust Score + Alerts → Local read-only API → React Security Dashboard
```

The API listens locally and exposes fixed JSON artifacts only: `summary`, `findings`, `timeline`, `ml`, `report`, `capabilities`, and `trust` (also `trust-score`). It never accepts filesystem paths or executes commands. Configure the dashboard with `VITE_BOOTGUARD_API`; it polls approximately every three seconds and shows backend-offline state without crashing.

The dashboard presents the real trust score, findings, timeline, host capability audit, model metadata, and trust-score factors. The `systemd/bootguard.service` deployment continues to run the real monitor and write the existing event logs.

## Testing and safe demo

Run `python3 -m compileall src scripts`, then the Phase 1–4 tests under `src/tests`. For a disposable BOSS VM demonstration, show a healthy baseline, create a controlled `/boot/bootguard-demo-test` file, make repeated controlled writes to demonstrate burst evidence, then create a controlled file below `/boot/grub/`. Inspect the integrity status, deterministic rule score, ML evidence, explanation, timeline, and dashboard update. Do not modify the active kernel, initramfs, or GRUB configuration; restore the VM snapshot after the demo.

## Security disclaimer

BootGuard provides integrity monitoring and anomaly evidence. An anomaly is not proof of malware. The ML score is not an attack probability. The Trust Score is a deterministic evidence summary, not a security guarantee. Capability absence (for example, TPM or Secure Boot) is host context, not proof of compromise.
