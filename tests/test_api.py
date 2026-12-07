from pathlib import Path

import pytest

from backend.app import app
from backend.models.common import SAMPLES_DIR


@pytest.fixture()
def client():
    app.config.update(TESTING=True)
    with app.test_client() as test_client:
        yield test_client


def test_health(client) -> None:
    response = client.get("/")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "running"
    assert payload["detectors"] == ["pe", "api", "network"]


def test_model_info(client) -> None:
    response = client.get("/model_info")
    assert response.status_code == 200
    detectors = response.get_json()["detectors"]
    assert set(detectors) == {"pe", "api", "network"}


def test_pe_demo(client) -> None:
    response = client.post("/predict_pe_sample")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["prediction"] in {"Malicious", "Benign"}


def test_api_demo(client) -> None:
    response = client.post("/predict_api")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total_rows"] > 0
    assert "overall_threat_level" in payload


def test_api_upload(client) -> None:
    sample = SAMPLES_DIR / "api_calls_sample.csv"
    if not sample.exists():
        pytest.skip("bundled API sample not present")
    with sample.open("rb") as handle:
        response = client.post(
            "/predict_api",
            data={"file": (handle, sample.name)},
            content_type="multipart/form-data",
        )
    assert response.status_code == 200
    assert response.get_json()["total_rows"] == 1999


def test_network_demo(client) -> None:
    response = client.post("/predict_traffic")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total_flows"] > 0
    assert "intrusions_detected" in payload


def test_admin_login(client) -> None:
    bad = client.post("/admin_login", json={"password": "wrong"})
    assert bad.status_code == 401
    good = client.post("/admin_login", json={"password": "test-password"})
    assert good.status_code == 200
