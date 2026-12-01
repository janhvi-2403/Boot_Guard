# BootGuard Web Console

A full security console for BootGuard. The **engine runs inside BOSS Linux**; the console opens in a browser on the Windows host. Every number on screen comes from the real BOSS machine. Nothing is mocked.

```
 WINDOWS HOST                          BOSS LINUX VM (headless, no window)
 ┌───────────────────────┐  :8085     ┌──────────────────────────────────────────┐
 │ Browser               │──(VirtualBox NAT)──► src/webapp/server.py              │
 │ http://127.0.0.1:8085 │            │   ├─ Attack Lab   (~/.bootguard-web/lab)  │
 └───────────────────────┘            │   ├─ inotify monitor (kernel events)     │
   code edited on Windows is live  ◄──┤   ├─ dpkg history  (/var/log/dpkg.log*)  │
   via the shared folder              │   ├─ Isolation Forest (scikit-learn)     │
   /media/sf_BOSS-BootGuard           │   └─ SQLite incident store, alert log    │
                                      └──────────────────────────────────────────┘
```

## Starting it

| What | Command |
|---|---|
| **One click (Windows)** | `powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1` |
| Replay only (VM off) | `... start_demo.ps1 -Replay` → `http://127.0.0.1:8086` |
| Stop web app + shut VM down | `... start_demo.ps1 -Stop` |
| Restart server inside BOSS | `bash /media/sf_BOSS-BootGuard/scripts/run_webapp.sh` |

`start_demo.ps1` starts the VM **headless** (no window needed), waits for SSH, starts the server, adds the port forward if missing, and opens the browser. If BOSS cannot be reached it falls back to **REPLAY** mode, which shows the last results recorded on BOSS (`webapp/recorded/`, saved automatically on every live request).

### One-time setup inside BOSS (needs your sudo password once)

```bash
sudo bash /media/sf_BOSS-BootGuard/scripts/boss_setup.sh --allow-update-demo
bash /media/sf_BOSS-BootGuard/scripts/run_webapp.sh
```

This step:
- **snapshots `/boot` including the root-only `grub.cfg`**, which enables the two GRUB attacks;
- allows **only** `apt-get install --reinstall -y <running-kernel-package>` without a password, which enables the *Legitimate update* and *Piggyback* scenarios from the browser;
- pre-downloads that package so the demo works offline.

Without this step those 4 scenarios show an "action needed" message. Everything else works.

## Pages

| Page | What it proves |
|---|---|
| **Overview** | Live trust score, BOSS host facts, alerts, and the map of 20 implemented + 3 research features |
| **Attack Lab** ⭐ | 15 scenarios run for real on a copy of `/boot`, animated through 9 pipeline stages: attack → inotify → signature check → SHA-256 scan → dpkg correlation → risk → Isolation Forest → sequence detector → verdict & response. Includes a one-click **auto-remediation** that rolls back and re-verifies by hash |
| **Real-time Monitor** | Raw kernel inotify stream, events/second, dropper demo |
| **Integrity & Hashing** | Signed baseline envelope, proof that lab = real kernel (same SHA-256), interactive **avalanche-effect** demo, full file inventory |
| **Context Correlation** | Decision logic, real dpkg activity on this machine, real boot-package transactions |
| **Risk Engine** | Interactive calculator using the exact `risk.py` formula, scoring table, last scenario's breakdown |
| **ML Model** ⭐ | Training-data provenance and composition, the 29 features, ROC curves, **threshold explorer** (live confusion matrix), score distribution, per-scenario detection, permutation importance, model vs rules vs hybrid, model card, downloadable dataset CSV |
| **Incidents & Timeline** | SQLite findings, scan sessions, alert log, timeline of the last incident |
| **Platform Security** | TPM / Secure Boot / IMA / auditd, lockdown, AppArmor, booted kernel command line |
| **Performance** | Scan time, hash throughput, RSS, CPU, ML inference time, per-attack detection latency |
| **Limitations & Roadmap** | Honest gaps and the research plan |

Deep links run a scenario directly, e.g. `http://127.0.0.1:8085/#lab?run=initramfs_backdoor`. You can bookmark one per attack.

## Measured on BOSS GNU/Linux 10 (kernel 6.1.0-51, 2 vCPU VM)

| Metric | Value |
|---|---|
| Full scan of the boot tree | ~0.85 s for 346 objects / 142 MB (~160 MB/s) |
| Real-time detection latency | 0.2 – 17 ms (kernel write → BootGuard) |
| Attacks detected (live run) | 11 of 11 executed: 9 CRITICAL, 2 fail-closed BLOCKED (4 more scenarios need the one-time setup) |
| Isolation Forest (held-out) | ROC-AUC 0.89, precision 0.89, recall 0.25 at default threshold |
| Rule engine (same test set) | precision 1.00, recall 0.90, F1 0.95 |
| Server memory | ~100–120 MB RSS |

These numbers are reproducible: re-train from the ML page and re-measure from the Performance page.

## Suggested demo flow (about 12 min)

1. **Overview** (1 min): "This is live data from BOSS Linux, running headless in the background."
2. **Integrity** (1 min): the lab kernel hash equals the real `/boot` kernel; type in the avalanche box.
3. **Attack Lab** (6 min), in this order:
   - Clean scan
   - Trojaned kernel
   - Initramfs backdoor
   - Timestomped grubenv ("size and date identical, only cryptography catches it")
   - Dropper ("file is gone, only real time caught it")
   - Baseline forgery
   - Key deletion ("fails closed")
   - **Auto-remediate**: trust score goes back to 100
4. **Correlation** (1 min): real dpkg transactions. If setup was done, run *Legitimate update*, then *Piggyback* (the honest limitation).
5. **ML Model** (2 min): where the data comes from, ROC, drag the threshold slider, model vs rules.
6. **Performance + Roadmap** (1 min).

## Bugs found and fixed while building this

| Bug | Impact | Fix |
|---|---|---|
| Scan ran on an unauthenticated baseline if the key was deleted | Attacker could forge the baseline and delete the key → "TRUSTED" | Fail closed (`cli.py`, lab) |
| Package correlation used substring matching (`"shim"`, `"grub"`) | Installing e.g. `node-set-immediate-shim` opened a "legitimate update" window | Exact dpkg package-name parsing (`correlation.py`) |
| Regular file → symlink reported as "metadata changed, content unchanged" | Initramfs hijack under-reported | Type substitution reported as MODIFIED (`scanner.py`) |
| New-file detection re-hashed nested directories repeatedly | 8 s scans | Single walk, hash only new files: 0.85 s (`scanner.py`) |
| ML feature `temporal_window_valid` was always 1 | Wasted feature | Compare raw seconds (`ml_model.py`) |
| Stored alerts listed only the LOGGER channel | Under-reported dispatch | Write the JSONL record last (`alerts.py`) |

Regression tests: `tests/test_webapp_lab.py`.
