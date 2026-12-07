import pytest

from backend.models.api_model import APIModel
from backend.models.intrusion_model import IntrusionModel
from backend.models.malware_model import MalwareModel


@pytest.fixture(scope="session")
def pe_model() -> MalwareModel:
    return MalwareModel()


@pytest.fixture(scope="session")
def api_model() -> APIModel:
    return APIModel()


@pytest.fixture(scope="session")
def network_model() -> IntrusionModel:
    return IntrusionModel()


def test_pe_detector_scores_bundled_sample(pe_model: MalwareModel) -> None:
    result = pe_model.predict_sample()
    assert "error" not in result
    assert result["prediction"] in {"Malicious", "Benign"}
    assert 0.0 <= result["probability_malicious"] <= 1.0
    assert result["top_features"]
    assert result["metrics"]["accuracy"] >= 0.5


def test_api_detector_scores_bundled_sample(api_model: APIModel) -> None:
    result = api_model.predict_sample(limit=40)
    assert "error" not in result
    assert result["total_rows"] == 40
    assert result["malicious_detected"] + result["benign_rows"] == 40
    assert 0.0 <= result["malicious_ratio"] <= 1.0
    assert len(result["probability_series"]) == 40
    assert result["top_features"]


def test_network_detector_scores_bundled_sample(network_model: IntrusionModel) -> None:
    result = network_model.predict_sample(limit=40)
    assert "error" not in result
    assert result["total_flows"] == 40
    assert result["intrusions_detected"] + result["normal_flows"] == 40
    assert result["overall_threat_level"] in {"Low", "Medium", "High"}
    assert result["top_features"]


def test_models_report_metrics(network_model: IntrusionModel) -> None:
    bundle = network_model.bundle()
    metrics = bundle.metrics
    assert 0.0 <= metrics["accuracy"] <= 1.0
    assert len(metrics["confusion_matrix"]) == 2
    assert metrics["features"] >= 30
