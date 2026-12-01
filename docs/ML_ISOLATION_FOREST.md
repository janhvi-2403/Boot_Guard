# BootGuard: Advanced Isolation Forest Machine Learning Module

## Overview
The **Isolation Forest Machine Learning Anomaly Detection Engine** (`src/core/ml_model.py`) has been fully integrated into BOSS-BootGuard. This component adds true unsupervised, tree-based machine learning anomaly detection to complement the deterministic rule engine.

---

## Technical Architecture

```mermaid
flowchart TD
    A["Filesystem Event + Correlation Context"] --> B["extract_sample_vector()\n29-Dimensional Feature Extractor"]
    B --> C["IsolationForestAnomalyDetector\n(Scikit-Learn IsolationForest)"]
    C --> D["Decision Function Score\nContinuous Distance Mapping"]
    D --> E["Calibrated Anomaly Score (0–100)\n+ Top Contributing Features"]
    E --> F["Ensemble Hybrid Classifier\n(src/core/ai_detector.py)"]
```

---

## 29-Dimensional Feature Vector Specification

| Indices | Group | Feature Names | Description |
|---|---|---|---|
| **0 – 3** | Integrity State | `is_modified`, `is_deleted`, `is_added`, `is_unchanged` | One-hot representation of filesystem transition |
| **4 – 7** | Asset Criticality | `is_kernel`, `is_grub`, `is_initrd`, `is_other_boot` | Specific boot-chain component classification |
| **8 – 12** | Change Dynamics | `size_delta_bytes`, `has_permission_tamper`, `has_owner_tamper`, `has_symlink_change`, `risk_score_rule` | Structural & permission divergence metrics |
| **13 – 16** | Temporal Signals | `hour_of_day`, `day_of_week`, `time_delta_seconds`, `is_burst_activity` | Normalized cyclic time and activity burst detection |
| **17 – 21** | System Context | `package_confirmed`, `lock_held`, `dpkg_active`, `is_boot_package_type`, `temporal_window_valid` | Package manager corroboration evidence |
| **22 – 25** | Correlation Class | `corr_expected`, `corr_unexpected`, `corr_lock_unconfirmed`, `corr_unresolved` | One-hot correlation engine verdict |
| **26 – 28** | Session Aggregates| `total_session_changes`, `anomaly_frequency_ratio`, `critical_assets_ratio` | Macro session-level impact features |

---

## Operational CLI Commands

### 1. Model Training
```bash
# Train from real security observation logs
python -m src.cli train-ml --data /var/log/bootguard/events.jsonl --model /var/lib/bootguard/models/isolation_forest.joblib

# Or auto-synthesize reference calibration profiles
python -m src.cli train-ml
```

### 2. Model Persistence
- **Binary Model:** `isolation_forest.joblib`
- **Metadata Envelope:** `model_metadata.json` (includes feature schema version, decision bounds, and sample counts).

---

## Validation & Test Suite
- **New Unit Test Suite:** `tests/test_ml_model.py`
  - Validates exact 29-feature schema matching.
  - Verifies rejection of insufficient training samples (< 10).
  - Tests continuous scoring of inliers vs. out-of-band kernel tampering outliers.
- **Project Test Status:** **45 / 45 passing tests (100%)** across 11 test modules in 9.77s.
