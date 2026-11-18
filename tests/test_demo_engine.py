"""Unit tests for BootGuard Live Demo & Attack Simulation Engine."""

from src.core.demo_engine import LiveDemoEngine


def test_demo_engine_initialization(tmp_path):
    engine = LiveDemoEngine(workspace_root=tmp_path)
    assert engine.baseline_path.exists()
    assert engine.key_path.exists()
    assert (engine.boot_dir / "vmlinuz-6.1.0-51-amd64").exists()


def test_demo_engine_clean_scenario(tmp_path):
    engine = LiveDemoEngine(workspace_root=tmp_path)
    res = engine.execute_scenario("clean")
    assert res["trust_score"] == 100
    assert res["status"] == "TRUSTED"
    assert res["hash_status"] == "VALID"
    assert res["ai_evaluation"]["anomaly_probability_pct"] < 5.0


def test_demo_engine_kernel_tamper(tmp_path):
    engine = LiveDemoEngine(workspace_root=tmp_path)
    res = engine.execute_scenario("kernel_tamper")
    assert res["trust_score"] <= 60
    assert res["status"] == "INVESTIGATION_REQUIRED"
    assert res["hash_status"] == "TAMPERED"
    assert res["ai_evaluation"]["anomaly_probability_pct"] >= 70.0


def test_demo_engine_legit_update(tmp_path):
    engine = LiveDemoEngine(workspace_root=tmp_path)
    res = engine.execute_scenario("legit_update")
    assert res["trust_score"] >= 85
    assert res["status"] == "TRUSTED"
    assert res["hash_status"] == "CORRELATED"
    assert res["ai_evaluation"]["classification"] == "BENIGN_UPDATE"


def test_demo_engine_baseline_forgery_fail_closed(tmp_path):
    engine = LiveDemoEngine(workspace_root=tmp_path)
    res = engine.execute_scenario("baseline_forgery")
    assert res["trust_score"] == 0
    assert res["status"] == "INVESTIGATION_REQUIRED"
    assert res["hash_status"] == "SIGNATURE_INVALID"


def test_demo_engine_auto_rebaseline(tmp_path):
    engine = LiveDemoEngine(workspace_root=tmp_path)
    # Tamper with legit update
    engine.execute_scenario("legit_update")
    # Execute Feature 10 auto rebaseline
    rebase_res = engine.auto_rebaseline()
    assert rebase_res["success"] is True
    # Verify scan is now clean 100/100
    scan_res = engine.execute_scenario("clean")
    assert scan_res["trust_score"] == 100
