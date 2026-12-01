# BootGuard — Boot-Chain Integrity & Threat Detection for BOSS GNU/Linux

**BootGuard** is a real-time security layer for **BOSS GNU/Linux** (and other Debian-based systems) that protects the boot chain: the kernel (`vmlinuz`), the initramfs, and the GRUB bootloader.

It answers one question an ordinary file-integrity checker cannot: **"This boot file changed — was it a legitimate update or an attack?"**

To do that, it combines:

- **Cryptographic integrity** — SHA-256 fingerprints of every boot file in an HMAC-signed baseline
- **Real-time kernel monitoring** — Linux `inotify` events the moment `/boot` is touched
- **Package-manager context** — correlation with real `dpkg` transactions within a 120-second window
- **Explainable risk scoring** — a 0–100 score with human-readable reasons
- **Machine learning** — an Isolation Forest anomaly model trained on real BOSS data
- **Attack-sequence detection & auto-remediation** — catches droppers and rolls back verified-bad files

Everything shown below was measured on a real **BOSS GNU/Linux 10 (pragya)** machine, kernel `6.1.0-51-amd64`.

![Overview](docs/screenshots/overview.png)

---

## Table of contents

- [How it works](#how-it-works)
- [Web console](#web-console)
- [Attack Lab — 15 real scenarios](#attack-lab--15-real-scenarios)
- [Machine learning model](#machine-learning-model)
- [Getting started](#getting-started)
- [Command-line usage](#command-line-usage)
- [Project structure](#project-structure)
- [Tests](#tests)
- [Limitations](#limitations)
- [Documentation](#documentation)

---

## How it works

```text
   /boot change (attack or update)
              │
              ▼
 ┌──────────────────────────┐
 │ 1. inotify monitor        │  kernel event in < 1 ms (MODIFY / CREATE / DELETE / ATTRIB)
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 2. Baseline verification  │  HMAC-SHA256 over RFC 8785 canonical JSON — forged baseline = refused
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 3. SHA-256 integrity scan │  content hash + mode / uid / gid / file type / symlink target
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 4. dpkg correlation       │  was a boot package (linux-image, grub, initramfs-tools…)
 │                           │  installed within ±120 s? reads /var/log/dpkg.log*
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 5. Risk engine            │  0–100 score + reasons (asset criticality × change × context)
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 6. Isolation Forest       │  29-feature anomaly score — second opinion for unknown patterns
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 7. Sequence detector      │  CREATE→MODIFY→DELETE droppers, bursts, multi-target changes
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐
 │ 8. Verdict & response     │  Boot Trust Score, alerts (journald / syslog / JSONL),
 │                           │  SQLite incident store, optional rollback + re-verify
 └──────────────────────────┘
```

### Expected change or attack? (dpkg correlation)

| Situation | Verdict | Risk |
|---|---|---|
| Boot file changed **and** a boot package was installed within 120 s | `EXPECTED_PACKAGE_UPDATE` | Low |
| dpkg lock held but **no** matching log entry | `TRANSACTION_LOCK_UNCONFIRMED` | High — a lock alone is never trusted |
| Logs exist but **no** package activity in the window | `UNEXPECTED_MODIFICATION` | Critical |
| No package logs available | `UNRESOLVED_NO_LOGS` | Investigate |

Package names are matched exactly (not as substrings), so a package like `libgrubby-foo` cannot open a correlation window for an attacker.

---

## Web console

The engine runs **inside BOSS Linux**; the console opens in a browser on the host. Every number on screen comes from the live BOSS machine.

| Page | What it shows |
|---|---|
| **Overview** | Boot Trust Score, host facts, scan history, recent alerts, feature map |
| **Attack Lab** | 15 real attacks, animated through all 9 pipeline stages |
| **Real-time Monitor** | Raw inotify stream, events per second, dropper demo |
| **Integrity & Hashing** | Signed baseline, proof lab = real kernel, avalanche-effect demo, file inventory |
| **Context Correlation** | Decision logic and the real dpkg history of this machine |
| **Risk Engine** | Interactive calculator using the exact scoring formula |
| **ML Model** | Dataset provenance, ROC curves, threshold explorer, feature importance, model card |
| **Incidents & Timeline** | SQLite findings, scan sessions, alert log |
| **Platform Security** | TPM, Secure Boot, IMA, auditd, lockdown, AppArmor |
| **Performance** | Scan time, hash throughput, memory, ML inference time, detection latency |
| **Limitations & Roadmap** | Known gaps and the research plan |

<table>
<tr>
<td><img src="docs/screenshots/integrity.png" alt="Integrity & Hashing"><br><sub><b>Integrity & Hashing</b> — signed baseline and avalanche effect</sub></td>
<td><img src="docs/screenshots/realtime.png" alt="Real-time Monitor"><br><sub><b>Real-time Monitor</b> — kernel inotify stream</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/correlation.png" alt="Context Correlation"><br><sub><b>Context Correlation</b> — real dpkg transactions</sub></td>
<td><img src="docs/screenshots/risk.png" alt="Risk Engine"><br><sub><b>Risk Engine</b> — explainable 0–100 scoring</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/incidents.png" alt="Incidents & Timeline"><br><sub><b>Incidents & Timeline</b></sub></td>
<td><img src="docs/screenshots/platform.png" alt="Platform Security"><br><sub><b>Platform Security</b> — TPM / Secure Boot / IMA</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/performance.png" alt="Performance"><br><sub><b>Performance</b></sub></td>
<td><img src="docs/screenshots/research.png" alt="Limitations & Roadmap"><br><sub><b>Limitations & Roadmap</b></sub></td>
</tr>
</table>

---

## Attack Lab — 15 real scenarios

Each scenario performs a **real** operation on a byte-identical copy of the machine's `/boot` (the real `/boot` is never modified), then runs the full BootGuard pipeline.

| Group | Scenarios |
|---|---|
| Kernel | Trojaned kernel image · Kernel downgrade / rollback · Rogue kernel dropped |
| Bootloader | GRUB `init=/bin/bash` hijack · Disable kernel security via GRUB · Timestomped `grubenv` |
| Initramfs | Initramfs backdoor (evil maid) · Symlink hijack of initrd |
| Anti-forensics | Boot artifact deletion · Baseline forgery · Forgery + signing-key deletion |
| Persistence | Permission tampering (world-writable initramfs) |
| Real-time | Create → modify → delete dropper |
| Benign | Legitimate kernel re-install (real `apt-get install --reinstall`) |
| Research gap | Piggyback during update — tampering inside a genuine update window |

**Example — Trojaned kernel image:** one byte of `vmlinuz` is flipped. inotify reports it in **0.84 ms**, the SHA-256 no longer matches the signed baseline, no dpkg transaction explains it, the risk is **95/100 CRITICAL**, and the Isolation Forest independently flags it as an anomaly (87/100).

<p align="center"><img src="docs/screenshots/lab-kernel-trojan.png" alt="Attack Lab - trojaned kernel" width="85%"></p>

---

## Machine learning model

An **Isolation Forest** (scikit-learn, 100 trees) trained **only on legitimate boot changes**, so it can flag behaviour it has never seen.

- **Data:** 509 findings from 284 events (385 benign / 124 attack). Attacks are actually executed on the lab copy of `/boot`; benign changes are time-stamped inside **real dpkg transactions** from the machine's own logs.
- **Features:** 29 per finding — integrity state, asset criticality, metadata changes, timing, package-manager context, correlation outcome, session aggregates.
- **Split:** trained on 70% of benign events; tested on the remaining benign events plus all attacks.
- **Runs:** CPU only, offline. Training ≈ 0.9 s, inference < 1 ms per finding.

| Detector (same test set) | Precision | Recall | F1 | ROC-AUC | False-positive rate |
|---|---|---|---|---|---|
| Isolation Forest | 88.6% | 25.0% | 0.39 | 0.89 | 3.5% |
| Rule engine | 100% | 90.3% | 0.95 | 0.99 | 0.0% |
| **Hybrid (ML or rules)** | **96.6%** | **91.1%** | **0.94** | **0.99** | 3.5% |

**Takeaways:**
- The model ranks attacks well (AUC 0.89) but is conservative at its default threshold, so it is used as a **second opinion** alongside the rules rather than on its own.
- The most important feature (permutation importance) is `time_delta_seconds` — the gap between a file change and the nearest package transaction.
- **Neither** detector catches the *piggyback* attack, which is the motivation for per-file provenance verification on the roadmap.

| | |
|---|---|
| ![ML overview](docs/screenshots/ml-overview.png) | ![ML evaluation](docs/screenshots/ml-evaluation.png) |
| ![Feature importance](docs/screenshots/ml-importance.png) | ![Model card](docs/screenshots/ml-model-card.png) |

More detail: [docs/ML_ISOLATION_FOREST.md](docs/ML_ISOLATION_FOREST.md)

---

## Getting started

### Requirements

- BOSS GNU/Linux 10 or another Debian-based distribution (the engine needs Linux for `inotify` and `/boot`)
- Python 3 (tested on 3.11 on BOSS)
- The core engine uses only the Python standard library. The ML model and tests need:

```bash
pip install -r requirements.txt   # pytest, scikit-learn, joblib, numpy
```

### Option A — Run on BOSS Linux directly

```bash
git clone https://github.com/janhvi-2403/Boot_Guard.git
cd Boot_Guard

# One-time setup: snapshot /boot (incl. root-only grub.cfg) and allow the
# legitimate-update demo to reinstall the running kernel package without a password
sudo bash scripts/boss_setup.sh --allow-update-demo

# Start the web console
bash scripts/run_webapp.sh
# → open http://127.0.0.1:8085
```

Stop it with `bash scripts/run_webapp.sh stop`.

### Option B — Windows host + BOSS VirtualBox VM (one click)

With the project folder shared into the VM at `/media/sf_BOSS-BootGuard` and SSH forwarded on port 2222:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1          # start VM headless + web app, open browser
powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1 -Replay  # offline replay of the last recorded session
powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1 -Stop    # stop web app and shut down the VM
```

If the VM can't be reached, the script falls back to **replay mode** (`webapp/recorded/`), which shows the last results recorded on BOSS.

Deep links run a scenario directly, e.g. `http://127.0.0.1:8085/#lab?run=initramfs_backdoor`.

---

## Command-line usage

```bash
# Generate an HMAC signing key (never created silently)
python3 -m src.cli baseline keygen --out /var/lib/bootguard/keys/baseline.key

# Create and sign a baseline of /boot
python3 -m src.cli baseline create --paths /boot \
    --out /var/lib/bootguard/baseline.json --key /var/lib/bootguard/keys/baseline.key

# Verify the baseline signature
python3 -m src.cli baseline verify \
    --baseline /var/lib/bootguard/baseline.json --key /var/lib/bootguard/keys/baseline.key

# Run an integrity scan (with dpkg correlation and risk scoring)
python3 -m src.cli scan \
    --baseline /var/lib/bootguard/baseline.json --key /var/lib/bootguard/keys/baseline.key

# Audit TPM, Secure Boot, IMA and auditd support
python3 -m src.cli audit-capabilities

# Query stored incidents
python3 -m src.cli report --severity CRITICAL

# Train the Isolation Forest model
python3 -m src.cli train-ml
```

A `systemd` service and timer for scheduled scans are in [systemd/](systemd/).

---

## Project structure

```text
Boot_Guard/
├── src/
│   ├── cli.py                  # command-line interface
│   ├── server.py               # legacy demo dashboard server
│   ├── core/
│   │   ├── integrity.py        # streaming SHA-256 + POSIX metadata, symlink-safe
│   │   ├── baseline.py         # RFC 8785 canonical JSON + HMAC-SHA256 signing
│   │   ├── scanner.py          # baseline vs current state diff
│   │   ├── correlation.py      # dpkg log / lock correlation (120 s window)
│   │   ├── risk.py             # bounded 0–100 risk score + reasons
│   │   ├── ml_model.py         # Isolation Forest, 29-feature extractor
│   │   ├── ai_detector.py      # hybrid rules + ML decision
│   │   ├── inotify_monitor.py  # raw inotify via ctypes
│   │   ├── sequence.py         # dropper / burst / multi-target detection
│   │   ├── remediation.py      # rollback + hash re-verification
│   │   ├── alerts.py           # journald / syslog / JSONL alerting
│   │   ├── capabilities.py     # TPM / Secure Boot / IMA / auditd probe
│   │   ├── storage.py          # SQLite (WAL) incident store
│   │   └── timeline.py, explain.py
│   └── webapp/
│       ├── server.py           # web console API
│       ├── lab.py              # Attack Lab: 15 scenarios, 9-stage pipeline
│       └── ml_eval.py          # dataset generation + model evaluation
├── webapp/                     # console front end (HTML / JS / CSS) + recorded replay data
├── scripts/                    # setup, launch and demo scripts
├── systemd/                    # service + timer units
├── config/                     # bootguard.conf
├── tests/                      # pytest suite
└── docs/                       # architecture, threat model, guides, screenshots
```

---

## Tests

```bash
python3 -m pytest -v tests
```

The suite (64 tests) covers hashing and metadata extraction, canonical JSON and HMAC verification, tampering and deletion detection, symlink and path-traversal safety, dpkg correlation and timezone handling, risk scoring, SQLite safety, the ML model, sequence detection, remediation, and the Attack Lab. Run it on Linux, since some components use `inotify` and `fcntl`.

---

## Limitations

- **Piggyback attacks:** tampering inside a genuine 120 s update window is accepted as expected. Planned fix: per-file provenance verification against what the package actually ships.
- **Root attacker:** an attacker with root can stop BootGuard or steal the HMAC key; TPM-sealed keys and IMA/EVM are on the roadmap.
- **ML data:** event timing is sampled around real transactions rather than months of live operation, and the rule score is one of the model's features.
- **Hardware trust:** in the test VM, TPM and Secure Boot are unavailable, so measured boot is not used yet.

See [docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md) and [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md).

---

## Documentation

| Document | Contents |
|---|---|
| [WEB_CONSOLE.md](docs/WEB_CONSOLE.md) | Web console pages, setup, measured results |
| [ML_ISOLATION_FOREST.md](docs/ML_ISOLATION_FOREST.md) | ML model and the 29 features |
| [LIVE_DEMO_RUNBOOK.md](docs/LIVE_DEMO_RUNBOOK.md) | Step-by-step live demo |
| [DEMO_GUIDE.md](docs/DEMO_GUIDE.md) | Demonstration guide |
| [architecture.md](docs/architecture.md) | System architecture |
| [threat_model.md](docs/threat_model.md) | Threat model and security boundaries |
| [NATIVE_LINUX_VALIDATION.md](docs/NATIVE_LINUX_VALIDATION.md) | Validation on native BOSS Linux |
| [TEST_RESULTS.md](docs/TEST_RESULTS.md) | Test results |
| [SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md) | Security limitations and disclosures |
| [RESEARCH_REVIEW.md](docs/RESEARCH_REVIEW.md) | Related research |
| [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | Implementation plan and verification matrix |

---

## License

Apache License 2.0. Developed as an open-source security enhancement for BOSS GNU/Linux.
