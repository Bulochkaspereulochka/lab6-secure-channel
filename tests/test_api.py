import json
import uuid

from fastapi.testclient import TestClient

import server.main as server_main
from crypto_common import AesKey, AesService, RsaService
from server.main import app

rsa, aes = RsaService(), AesService()


def _open_session(client, session_id=None, aes_key=None, payload=None):
    r = client.get("/api/crypto-keys/rsa-public-key")
    rsa_id, public_key = r.headers["x-rsa-id"], r.json()["publicKey"]
    aes_key = aes_key or aes.generate_secret_key()
    session_id = session_id or str(uuid.uuid4())
    if payload is None:
        payload = {"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv}
    r = client.post("/api/secure-channel/session",
                    json={"data": rsa.encrypt(public_key, json.dumps(payload))}, headers={"x-rsa-id": rsa_id})
    return r, session_id, aes_key


def test_server_starts_with_10_key_pairs_on_every_start():
    with TestClient(app):
        pass
    with TestClient(app) as client:
        assert client.get("/api/crypto-keys/rsa-public-key/10").status_code == 200
        assert client.get("/api/crypto-keys/rsa-public-key/11").status_code == 404


def test_generate_and_get_public_key():
    with TestClient(app) as client:
        r = client.post("/api/crypto-keys/generate/rsa-keys")
        assert r.status_code == 200
        key_id = r.json()["id"]
        r = client.get(f"/api/crypto-keys/rsa-public-key/{key_id}")
        assert r.status_code == 200
        assert isinstance(r.json(), str) and len(r.json()) > 100


def test_generate_rsa_keys_error_returns_400(monkeypatch):
    def broken():
        raise RuntimeError("test failure")
    with TestClient(app) as client:
        monkeypatch.setattr(server_main.rsa_service, "generate_crypto_keys", broken)
        r = client.post("/api/crypto-keys/generate/rsa-keys")
        assert r.status_code == 400
        assert "test failure" in r.json()["detail"]


def test_unknown_public_key_returns_404():
    with TestClient(app) as client:
        assert client.get("/api/crypto-keys/rsa-public-key/99999").status_code == 404


def test_full_secure_exchange():
    with TestClient(app) as client:
        r, session_id, aes_key = _open_session(client)
        assert r.status_code == 200 and r.json()["status"] == "stored"
        r = client.post("/api/secure-channel/message",
                        json={"data": aes.encrypt(aes_key, "Hello")}, headers={"x-session-id": session_id})
        assert r.status_code == 200
        body = r.json()
        assert body["iv"] != aes_key.iv  # відповідь шифрується з новим IV
        answer = aes.decrypt(AesKey(key=aes_key.key, iv=body["iv"]), body["data"])
        assert answer.startswith("Hello. Received: ")


def test_invalid_session_params_return_400():
    good = aes.generate_secret_key()
    with TestClient(app) as client:
        bad_payloads = [
            {"sessionId": "not-a-uuid", "key": good.key, "iv": good.iv},
            {"sessionId": str(uuid.uuid4()), "key": "AAAA", "iv": good.iv},
            {"sessionId": str(uuid.uuid4()), "key": good.key, "iv": "%%%"},
            {"sessionId": str(uuid.uuid4()), "key": good.key},
        ]
        for payload in bad_payloads:
            r, _, _ = _open_session(client, payload=payload)
            assert r.status_code == 400, payload


def test_repeated_session_id_returns_409():
    with TestClient(app) as client:
        r, session_id, _ = _open_session(client)
        assert r.status_code == 200
        r, _, _ = _open_session(client, session_id=session_id)
        assert r.status_code == 409


def test_unknown_session_returns_404():
    with TestClient(app) as client:
        r = client.post("/api/secure-channel/message",
                        json={"data": "AAAA"}, headers={"x-session-id": str(uuid.uuid4())})
        assert r.status_code == 404
