"""Phase 3 ML tests. Synthetic events here are TEST ONLY, never production data."""
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SRC))

from event_loader import SecurityEvent
from feature_engine import extract_features_with_context
from ml_anomaly_detector import (FEATURE_NAMES, MLUnavailableError, build_feature_matrix,
    combine_rule_and_ml, feature_vector, load_model, predict, train_model)
from anomaly_detector import analyze_events


def event(i, status="UNCHANGED", path="/boot/vmlinuz-test", risk_score=0):
    return SecurityEvent(2, f"test-{i}", datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=i),
        "INTEGRITY_CHECK", "test", ["MODIFY"], path, status, None, None,
        "LOW" if not risk_score else "HIGH", risk_score, "test only", {})


class TestPhase3ML(unittest.TestCase):
    def test_vector_is_numeric_and_stable(self):
        features = extract_features_with_context([event(1)])
        vector = feature_vector(features[0])
        self.assertEqual(len(vector), len(FEATURE_NAMES))
        self.assertTrue(all(isinstance(value, float) for value in vector))

    def test_missing_context_is_safe(self):
        _, matrix = build_feature_matrix([event(1)])
        self.assertEqual(matrix.shape, (1, len(FEATURE_NAMES)))

    def test_insufficient_observations_refuses_training(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(MLUnavailableError):
                train_model([event(i) for i in range(9)], model_path=Path(directory)/"m.joblib", metadata_path=Path(directory)/"m.json")

    def test_training_persistence_and_prediction(self):
        with tempfile.TemporaryDirectory() as directory:
            model, metadata = Path(directory)/"m.joblib", Path(directory)/"m.json"
            observations = [event(i) for i in range(12)]
            saved = train_model(observations, model_path=model, metadata_path=metadata)
            self.assertEqual(saved["training_source"], "REAL_BOOTGUARD_DATA")
            loaded, loaded_metadata = load_model(model, metadata)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded_metadata["feature_names"], list(FEATURE_NAMES))
            predictions = predict(extract_features_with_context(observations), model_path=model, metadata_path=metadata)
            self.assertEqual(predictions["test-0"].status, "AVAILABLE")

    def test_rule_analysis_survives_ml_unavailable(self):
        events = [event(1, "MODIFIED", "/boot/grub/grub.cfg", 100)]
        results, _ = analyze_events(events)
        combine_rule_and_ml(results, extract_features_with_context(events), model_path=Path("missing.joblib"), metadata_path=Path("missing.json"))
        self.assertEqual(results[0].context["ml_status"], "UNAVAILABLE")
        self.assertTrue(results[0].reasons)


if __name__ == "__main__":
    unittest.main()
