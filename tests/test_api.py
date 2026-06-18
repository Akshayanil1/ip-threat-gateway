import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.redis_client import get_redis
from app.config import THREAT_SET_KEY, CACHE_PREFIX

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_redis():
    r = get_redis()
    r.flushdb()
    yield
    r.flushdb()


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "IP Threat Gateway" in response.text


def test_check_ip_clean():
    r = get_redis()
    r.sadd(THREAT_SET_KEY, "10.0.0.1")

    response = client.get("/check?ip=192.168.1.1")
    assert response.status_code == 200
    data = response.json()
    assert data["ip"] == "192.168.1.1"
    assert data["verdict"] == "allow"
    assert data["is_threat"] is False
    assert data["cached"] is False


def test_check_ip_threat():
    r = get_redis()
    r.sadd(THREAT_SET_KEY, "1.2.3.4")

    response = client.get("/check?ip=1.2.3.4")
    assert response.status_code == 200
    data = response.json()
    assert data["ip"] == "1.2.3.4"
    assert data["verdict"] == "deny"
    assert data["is_threat"] is True


def test_check_ip_cached():
    r = get_redis()
    r.sadd(THREAT_SET_KEY, "5.6.7.8")

    response1 = client.get("/check?ip=5.6.7.8")
    assert response1.status_code == 200
    assert response1.json()["cached"] is False

    response2 = client.get("/check?ip=5.6.7.8")
    assert response2.status_code == 200
    assert response2.json()["cached"] is True


def test_stats():
    r = get_redis()
    r.sadd(THREAT_SET_KEY, "1.1.1.1", "2.2.2.2", "3.3.3.3")

    response = client.get("/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["threat_ips"] == 3


def test_check_invalid_ip():
    response = client.get("/check?ip=not-an-ip")
    assert response.status_code == 422 or response.status_code == 200


def test_load_threats_endpoint():
    response = client.post("/load-threats")
    assert response.status_code == 200
    data = response.json()
    assert "loaded" in data
    assert "status" in data
