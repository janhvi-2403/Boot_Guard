"""
Isolation Forest dataset generation and evaluation on a real BOSS Linux host.

Dataset construction (honest description, also shipped inside the report):
  * Attack samples  - every attack scenario is EXECUTED on the lab copy of the real
                      /boot; the resulting integrity findings (real paths, sizes,
                      hashes, metadata diffs) are captured from a real scan.
  * Benign samples  - package-style changes (kernel upgrade, initramfs regeneration,
                      GRUB update, old-kernel removal) are performed on the lab copy,
                      then time-stamped inside REAL boot-package transactions taken
                      from this machine's /var/log/dpkg.log* history.
  * Attack timing   - attack samples are time-stamped on the same days as the real
                      transactions but outside the 120 s correlation window, so the
                      model cannot cheat on "hour of day".
  * Hard cases      - "piggyback" attacks are stamped INSIDE real transaction windows
                      and labelled as attacks: the known blind spot of time correlation.

The Isolation Forest is trained on benign training samples only (unsupervised novelty
detection) and evaluated on held-out benign samples plus all attack samples.
"""

from __future__ import annotations

import csv
import json
import random
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from src.core.correlation import correlate_finding
from src.core.ml_model import FEATURE_NAMES, IsolationForestAnomalyDetector, extract_sample_vector
from src.core.risk import calculate_finding_risk
from src.core.scanner import scan_against_baseline
from src.core.baseline import load_and_verify_baseline
from src.core.correlation import is_boot_package_event
from src.webapp.lab import AttackLab, NeedsAction, boot_transactions

ATTACK_FOOTPRINTS = [
    "kernel_trojan", "kernel_downgrade", "grub_init_bash", "grub_disable_security", "initramfs_backdoor",
    "rogue_kernel", "evidence_deletion", "permission_tamper", "timestomp_grubenv", "symlink_hijack",
]
BENIGN_FOOTPRINTS = ["kernel_upgrade", "initramfs_regen", "grub_update", "kernel_removal"]

FEATURE_GROUPS = {
    "Integrity state": FEATURE_NAMES[0:4],
    "Asset criticality": FEATURE_NAMES[4:8],
    "Change & metadata": FEATURE_NAMES[8:13],
    "Temporal": FEATURE_NAMES[13:17],
    "Package-manager context": FEATURE_NAMES[17:22],
    "Correlation outcome": FEATURE_NAMES[22:26],
    "Session aggregate": FEATURE_NAMES[26:29],
}


def _changed(lab: AttackLab) -> List[Dict[str, Any]]:
    payload, status, _ = load_and_verify_baseline(lab.baseline_path, lab.key_path)
    if status != "VALID":
        return []
    return [f for f in scan_against_baseline(payload)
            if f.get("category") != "UNCHANGED" and f.get("file_type") != "DIRECTORY"]


def _benign_mutation(lab: AttackLab, kind: str) -> None:
    k = lab.kernel_version()
    boot = lab.boot
    grub = boot / "grub" / "grub.cfg"
    if kind == "kernel_upgrade":
        parts = k.split("-")
        try:
            parts[2] = str(int(parts[2]) + 1)
        except (IndexError, ValueError):
            parts.append("new")
        nk = "-".join(parts)
        for prefix in ("vmlinuz-", "initrd.img-", "config-", "System.map-"):
            src = boot / f"{prefix}{k}"
            if src.is_file():
                data = src.read_bytes()
                (boot / f"{prefix}{nk}").write_bytes(data + nk.encode())
        if grub.is_file():
            grub.write_text(grub.read_text(encoding="utf-8", errors="replace") + f"\n# menuentry for {nk}\n", encoding="utf-8")
    elif kind == "initramfs_regen":
        with open(boot / f"initrd.img-{k}", "ab") as fh:
            fh.write(b"\0" * 2048)
    elif kind == "grub_update":
        if grub.is_file():
            grub.write_text(grub.read_text(encoding="utf-8", errors="replace") + "\n### END /etc/grub.d/41_custom ###\n", encoding="utf-8")
        else:
            env = boot / "grub" / "grubenv"
            data = env.read_bytes()
            env.write_bytes(data.replace(b"#", b"saved_entry=0\n", 1)[: len(data)])
    elif kind == "kernel_removal":
        old = [p for p in boot.glob("vmlinuz-*") if p.name != f"vmlinuz-{k}"]
        if old:
            ov = old[0].name[len("vmlinuz-"):]
            for prefix in ("vmlinuz-", "initrd.img-", "config-", "System.map-"):
                p = boot / f"{prefix}{ov}"
                if p.exists():
                    p.unlink()
        if grub.is_file():
            grub.write_text(grub.read_text(encoding="utf-8", errors="replace") + "\n# old kernel entries removed\n", encoding="utf-8")


def collect_footprints(lab: AttackLab) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]], List[str]]:
    attacks: Dict[str, List[Dict[str, Any]]] = {}
    benign: Dict[str, List[Dict[str, Any]]] = {}
    skipped: List[str] = []
    for aid in ATTACK_FOOTPRINTS:
        lab.restore()
        try:
            lab._do_attack(aid)
        except NeedsAction as e:
            skipped.append(f"{aid}: {e}")
            continue
        fs = _changed(lab)
        if fs:
            attacks[aid] = fs
    for kind in BENIGN_FOOTPRINTS:
        lab.restore()
        _benign_mutation(lab, kind)
        fs = _changed(lab)
        if fs:
            benign[kind] = fs
    lab.restore()
    return attacks, benign, skipped


def _near(dt: datetime, txs: List[Dict[str, Any]], seconds: int) -> bool:
    return any(tx["start_dt"] - timedelta(seconds=seconds) <= dt <= tx["end_dt"] + timedelta(seconds=seconds) for tx in txs)


def _make_samples(footprint: List[Dict[str, Any]], when: datetime, corr_events, label: int,
                  scenario: str, group: str) -> List[Dict[str, Any]]:
    out = []
    crit = sum(1 for f in footprint if any(x in f["path"].lower() for x in ("vmlinuz", "grub", "initrd")))
    ctx = {"total_changes": max(1, len(footprint)), "anomalies_count": 0, "critical_assets_changed": crit}
    for f in footprint:
        fc = dict(f)
        fc["timestamp"] = when.isoformat()
        corr = correlate_finding(fc["path"], fc["timestamp"], corr_events, lock_active=False)
        score, sev, _ = calculate_finding_risk(fc, corr)
        fc["risk_score"] = score
        out.append({"finding": fc, "correlation": corr, "context": ctx, "label": label,
                    "scenario": scenario, "group": group, "severity": sev, "when": when.isoformat()})
    return out


def build_dataset(lab: AttackLab, seed: int = 7, benign_events: int = 160, attack_events_each: int = 14,
                  piggyback_events: int = 12) -> Dict[str, Any]:
    rng = random.Random(seed)
    history = lab.dpkg_events()
    txs = boot_transactions(history)
    if not txs:
        raise RuntimeError("No boot-package transactions found in /var/log/dpkg.log* - cannot build a realistic benign set.")
    corr_events = [e for e in history if is_boot_package_event(e)]

    attacks, benign, skipped = collect_footprints(lab)
    samples: List[Dict[str, Any]] = []
    event_id = 0

    def tx_time(tx) -> datetime:
        span = max(0.0, (tx["end_dt"] - tx["start_dt"]).total_seconds())
        return tx["start_dt"] + timedelta(seconds=rng.uniform(0, span) + rng.uniform(1, 100))

    for _ in range(benign_events):
        kind = rng.choice(list(benign.keys()))
        s = _make_samples(benign[kind], tx_time(rng.choice(txs)), corr_events, 0, kind, "benign")
        for x in s:
            x["event_id"] = event_id
        event_id += 1
        samples.extend(s)

    for aid, fp in attacks.items():
        n = 0
        while n < attack_events_each:
            tx = rng.choice(txs)
            when = tx["end_dt"] + timedelta(seconds=rng.choice([-1, 1]) * rng.uniform(600, 6 * 3600))
            if _near(when, txs, 300):
                continue
            s = _make_samples(fp, when, corr_events, 1, aid, "attack")
            for x in s:
                x["event_id"] = event_id
            event_id += 1
            samples.extend(s)
            n += 1

    if "kernel_trojan" in attacks:
        for _ in range(piggyback_events):
            s = _make_samples(attacks["kernel_trojan"], tx_time(rng.choice(txs)), corr_events, 1, "piggyback", "attack")
            for x in s:
                x["event_id"] = event_id
            event_id += 1
            samples.extend(s)

    return {"samples": samples, "transactions": txs, "skipped": skipped,
            "footprints": {"attack": {k: len(v) for k, v in attacks.items()},
                           "benign": {k: len(v) for k, v in benign.items()}}}


def _hist(values: np.ndarray, edges: np.ndarray) -> List[int]:
    h, _ = np.histogram(values, bins=edges)
    return [int(x) for x in h]


def train_and_evaluate(lab: AttackLab, seed: int = 7, contamination: float = 0.02) -> Dict[str, Any]:
    from sklearn.metrics import (accuracy_score, confusion_matrix, precision_recall_fscore_support,
                                 roc_auc_score, roc_curve)

    t0 = time.time()
    ds = build_dataset(lab, seed=seed)
    samples = ds["samples"]
    rng = random.Random(seed)

    benign_events = sorted({s["event_id"] for s in samples if s["label"] == 0})
    rng.shuffle(benign_events)
    n_train = int(len(benign_events) * 0.7)
    train_events = set(benign_events[:n_train])
    for s in samples:
        s["split"] = "train" if s["event_id"] in train_events else "test"

    train = [s for s in samples if s["split"] == "train"]
    test = [s for s in samples if s["split"] == "test"]

    model_path = lab.ml_dir / "isolation_forest.joblib"
    meta_path = lab.ml_dir / "model_metadata.json"
    detector = IsolationForestAnomalyDetector(model_path=model_path, metadata_path=meta_path)
    t_train = time.time()
    meta = detector.train([(s["finding"], s["correlation"], s["context"]) for s in train], contamination=contamination)
    train_ms = (time.time() - t_train) * 1000

    def vec(s):
        return extract_sample_vector(s["finding"], s["correlation"], s["context"])

    X_train = np.array([vec(s) for s in train], dtype=np.float64)
    X_test = np.array([vec(s) for s in test], dtype=np.float64)
    y_test = np.array([s["label"] for s in test])

    t_inf = time.time()
    dec = detector.model.decision_function(X_test)
    infer_us = (time.time() - t_inf) / max(1, len(X_test)) * 1e6
    pred_if = (detector.model.predict(X_test) == -1).astype(int)
    score_if = -dec
    risk = np.array([s["finding"]["risk_score"] for s in test], dtype=float)
    pred_rule = (risk >= 50).astype(int)

    def metrics(y, pred, score) -> Dict[str, Any]:
        p, r, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
        cm = confusion_matrix(y, pred, labels=[0, 1])
        tn, fp, fn, tp = (int(x) for x in cm.ravel())
        fpr_c, tpr_c, _ = roc_curve(y, score)
        idx = np.unique(np.linspace(0, len(fpr_c) - 1, min(len(fpr_c), 60)).astype(int))
        return {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f1), 4),
                "accuracy": round(float(accuracy_score(y, pred)), 4),
                "false_positive_rate": round(fp / max(1, fp + tn), 4),
                "roc_auc": round(float(roc_auc_score(y, score)), 4),
                "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
                "roc": [{"fpr": round(float(fpr_c[i]), 4), "tpr": round(float(tpr_c[i]), 4)} for i in idx]}

    m_if = metrics(y_test, pred_if, score_if)
    m_rule = metrics(y_test, pred_rule, risk)
    pred_hybrid = np.maximum(pred_if, pred_rule)
    m_hybrid = metrics(y_test, pred_hybrid, np.maximum(score_if / max(1e-9, float(np.abs(score_if).max())), risk / 100.0))
    test_scores = [{"s": round(float(score_if[i]), 5), "y": int(y_test[i]), "scenario": test[i]["scenario"],
                    "risk": int(risk[i])} for i in range(len(test))]

    # Per-scenario detection rates
    per_scenario: Dict[str, Dict[str, Any]] = {}
    for i, s in enumerate(test):
        d = per_scenario.setdefault(s["scenario"], {"scenario": s["scenario"], "label": s["label"], "n": 0, "if_flagged": 0, "rule_flagged": 0})
        d["n"] += 1
        d["if_flagged"] += int(pred_if[i])
        d["rule_flagged"] += int(pred_rule[i])
    scen = []
    for d in per_scenario.values():
        d["if_rate"] = round(d["if_flagged"] / d["n"], 4)
        d["rule_rate"] = round(d["rule_flagged"] / d["n"], 4)
        scen.append(d)
    scen.sort(key=lambda d: (d["label"], d["scenario"]))

    # Permutation importance (drop in ROC-AUC)
    base_auc = m_if["roc_auc"]
    prng = np.random.default_rng(seed)
    importance = []
    for j, name in enumerate(FEATURE_NAMES):
        drops = []
        for _ in range(3):
            Xp = X_test.copy()
            Xp[:, j] = prng.permutation(Xp[:, j])
            drops.append(base_auc - roc_auc_score(y_test, -detector.model.decision_function(Xp)))
        importance.append({"feature": name, "importance": round(float(np.mean(drops)), 4)})
    importance.sort(key=lambda d: -d["importance"])

    # Score histogram
    edges = np.linspace(float(score_if.min()), float(score_if.max()) + 1e-9, 21)
    threshold = -float(meta["decision_bounds"]["threshold"])
    hist = {"edges": [round(float(e), 4) for e in edges], "benign": _hist(score_if[y_test == 0], edges),
            "attack": _hist(score_if[y_test == 1], edges), "threshold": round(threshold, 4)}

    # Feature statistics (benign training distribution, used for explanations)
    mean = X_train.mean(axis=0)
    std = X_train.std(axis=0)
    attack_mean = X_test[y_test == 1].mean(axis=0) if (y_test == 1).any() else np.zeros(len(FEATURE_NAMES))
    benign_test_mean = X_test[y_test == 0].mean(axis=0) if (y_test == 0).any() else np.zeros(len(FEATURE_NAMES))
    features = [{"name": n, "group": g, "benign_mean": round(float(mean[i]), 4), "benign_std": round(float(std[i]), 4),
                 "attack_mean": round(float(attack_mean[i]), 4), "benign_test_mean": round(float(benign_test_mean[i]), 4)}
                for g, names in FEATURE_GROUPS.items() for n in names for i in [FEATURE_NAMES.index(n)]]

    # Dataset composition & preview
    comp: Dict[str, Dict[str, Any]] = {}
    for s in samples:
        c = comp.setdefault(s["scenario"], {"scenario": s["scenario"], "label": "attack" if s["label"] else "benign",
                                            "events": set(), "samples": 0, "train": 0, "test": 0})
        c["events"].add(s["event_id"])
        c["samples"] += 1
        c[s["split"]] += 1
    composition = [{**{k: v for k, v in c.items() if k != "events"}, "events": len(c["events"])} for c in comp.values()]
    composition.sort(key=lambda c: (c["label"], c["scenario"]))

    preview = []
    pick = rng.sample(range(len(test)), min(40, len(test)))
    for i in sorted(pick, key=lambda i: test[i]["label"]):
        s = test[i]
        preview.append({"scenario": s["scenario"], "label": "attack" if s["label"] else "benign",
                        "path": lab._rel(s["finding"]["path"]), "category": s["finding"]["category"],
                        "correlation": s["correlation"].get("status"), "risk": s["finding"]["risk_score"],
                        "when": s["when"][:19], "if_score": round(float(score_if[i]), 4),
                        "if_flag": bool(pred_if[i])})

    # CSV export of the full feature matrix
    csv_path = lab.ml_dir / "dataset.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["event_id", "scenario", "label", "split", "path", "category", "correlation", *FEATURE_NAMES])
        for s in samples:
            w.writerow([s["event_id"], s["scenario"], s["label"], s["split"], lab._rel(s["finding"]["path"]),
                        s["finding"]["category"], s["correlation"].get("status"), *[round(v, 5) for v in vec(s)]])

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": lab.kernel_version(),
        "duration_s": round(time.time() - t0, 1),
        "model": {"type": "IsolationForest (scikit-learn)", "n_estimators": 100, "contamination": contamination,
                  "features": len(FEATURE_NAMES), "training_samples": len(train), "train_ms": round(train_ms, 1),
                  "inference_us_per_sample": round(infer_us, 1), "threshold": meta["decision_bounds"]["threshold"],
                  "random_state": 42, "schema_version": meta["schema_version"], "runs_on": "CPU only, offline"},
        "dataset": {
            "total_samples": len(samples), "total_events": len({s["event_id"] for s in samples}),
            "benign_samples": sum(1 for s in samples if s["label"] == 0),
            "attack_samples": sum(1 for s in samples if s["label"] == 1),
            "train_samples": len(train), "test_samples": len(test),
            "composition": composition, "preview": preview, "footprints": ds["footprints"], "skipped": ds["skipped"],
            "real_transactions": [{"start": t["start"], "end": t["end"], "packages": t["packages"], "events": t["event_count"]}
                                  for t in ds["transactions"]],
            "method": [
                "Attack findings come from executing each attack on a copy of this machine's real /boot and scanning it.",
                "Benign findings come from package-style changes, time-stamped inside real boot-package transactions from /var/log/dpkg.log*.",
                "Attack timestamps are on the same days as real transactions but outside the correlation window.",
                "Piggyback attacks are stamped inside real transaction windows and labelled as attacks (hard cases).",
                "Training uses 70% of benign events only; evaluation uses the remaining benign events plus all attacks.",
            ],
            "limitations": [
                "Event timing is sampled around real transactions, not observed over months of live operation.",
                "The rule score is one of the 29 features, so the model is not independent of the rule engine.",
                "Attack variety is limited to the implemented scenarios; unseen techniques may score differently.",
            ],
        },
        "metrics": {"isolation_forest": m_if, "rule_engine": m_rule, "hybrid": m_hybrid},
        "test_scores": test_scores,
        "per_scenario": scen, "importance": importance, "histogram": hist, "features": features,
        "feature_groups": {g: list(n) for g, n in FEATURE_GROUPS.items()},
        "stats": {"mean": [float(x) for x in mean], "std": [float(x) for x in std]},
    }
    (lab.ml_dir / "ml_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def load_report(lab: AttackLab) -> Optional[Dict[str, Any]]:
    p = lab.ml_dir / "ml_report.json"
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def load_detector(lab: AttackLab) -> Optional[IsolationForestAnomalyDetector]:
    det = IsolationForestAnomalyDetector(model_path=lab.ml_dir / "isolation_forest.joblib",
                                         metadata_path=lab.ml_dir / "model_metadata.json")
    return det if det.load() else None
