"""
PhantomChat backend tests.

Run from the repository root:
    pip install -r backend/requirements.txt -r backend/requirements-dev.txt
    pytest backend/tests -q
"""

import importlib
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    import main

    importlib.reload(main)
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "test.db")
    with TestClient(main.app) as c:
        yield c


def register(client, user_id, password="secret123"):
    return client.post("/api/register", json={
        "user_id": user_id,
        "password": password,
        "ecdh_public_key": {"kty": "EC", "crv": "P-384"},
        "ecdsa_public_key": {"kty": "EC", "crv": "P-384"},
        "encrypted_key_vault": "dGVzdA==",
    })


def test_health_and_static(client):
    assert client.get("/api/health").json()["status"] == "ok"
    r = client.get("/")
    assert r.status_code == 200
    assert "PhantomChat" in r.text


def test_register_login_and_check(client):
    assert client.get("/api/check/alice").json() == {"available": True, "exists": False}
    r = register(client, "alice")
    assert r.status_code == 201
    assert r.json()["token"]

    assert register(client, "alice").status_code == 409
    assert client.get("/api/check/alice").json()["exists"] is True

    ok = client.post("/api/login", json={"user_id": "alice", "password": "secret123"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["encrypted_key_vault"] == "dGVzdA=="
    assert body["token"]

    bad = client.post("/api/login", json={"user_id": "alice", "password": "wrongpw"})
    assert bad.status_code == 401
    missing = client.post("/api/login", json={"user_id": "nobody", "password": "whatever"})
    assert missing.status_code == 404


def test_long_password_over_72_bytes(client):
    """bcrypt 5.x raises on >72-byte passwords; we must pre-hash instead of 500ing."""
    long_pw = "p" * 120
    assert register(client, "longpw", long_pw).status_code == 201
    r = client.post("/api/login", json={"user_id": "longpw", "password": long_pw})
    assert r.status_code == 200
    r = client.post("/api/login", json={"user_id": "longpw", "password": "p" * 119})
    assert r.status_code == 401


def test_invalid_handle_rejected(client):
    assert register(client, "bad handle!").status_code == 422
    assert register(client, "x").status_code == 422


def test_websocket_requires_valid_token(client):
    token = register(client, "alice").json()["token"]

    with client.websocket_connect("/ws/alice?token=wrong") as ws:
        with pytest.raises(Exception):
            ws.receive_json()

    with client.websocket_connect(f"/ws/alice?token={token}") as ws:
        ws.send_json({"type": "ping"})
        assert ws.receive_json() == {"type": "pong"}


def test_relay_receipts_and_offline_queue(client):
    ta = register(client, "alice").json()["token"]
    tb = register(client, "bob").json()["token"]

    # Bob offline: message is queued, receipt says not delivered
    with client.websocket_connect(f"/ws/alice?token={ta}") as wa:
        wa.send_json({"type": "message", "recipient_id": "bob", "payload": "opaque"})
        receipt = wa.receive_json()
        assert receipt["type"] == "receipt"
        assert receipt["delivered"] is False

    # Bob comes online and gets the queued message with server-stamped sender
    with client.websocket_connect(f"/ws/bob?token={tb}") as wb:
        msg = wb.receive_json()
        assert msg["type"] == "message"
        assert msg["payload"] == "opaque"
        assert msg["sender_id"] == "alice"
        # Round-trip ping so flush_offline_messages finishes DB cleanup before teardown
        wb.send_json({"type": "ping"})
        assert wb.receive_json() == {"type": "pong"}


def test_chunked_relay_sends_single_final_receipt(client):
    ta = register(client, "alice").json()["token"]
    tb = register(client, "bob").json()["token"]

    with client.websocket_connect(f"/ws/bob?token={tb}") as wb:
        wb.send_json({"type": "ping"})
        assert wb.receive_json() == {"type": "pong"}

        with client.websocket_connect(f"/ws/alice?token={ta}") as wa:
            assert wb.receive_json() == {"type": "presence", "user_id": "alice", "online": True}

            for idx in range(3):
                wa.send_json({
                    "type": "chunk",
                    "recipient_id": "bob",
                    "transfer_id": "tx-1",
                    "chunk_index": idx,
                    "total_chunks": 3,
                    "data": f"part-{idx}",
                })
                relayed = wb.receive_json()
                assert relayed["type"] == "chunk"
                assert relayed["chunk_index"] == idx
                assert relayed["sender_id"] == "alice"

            # Only ONE receipt should arrive (for the final chunk)
            receipt = wa.receive_json()
            assert receipt["type"] == "receipt"
            assert receipt["delivered"] is True

            wa.send_json({"type": "ping"})
            assert wa.receive_json() == {"type": "pong"}


def test_session_takeover_does_not_mark_user_offline(client):
    ta1 = register(client, "alice").json()["token"]
    ta2 = client.post("/api/login", json={"user_id": "alice", "password": "secret123"}).json()["token"]

    ws1 = client.websocket_connect(f"/ws/alice?token={ta1}")
    ws1.__enter__()
    ws1.send_json({"type": "ping"})
    assert ws1.receive_json() == {"type": "pong"}

    with client.websocket_connect(f"/ws/alice?token={ta2}") as ws2:
        ws2.send_json({"type": "ping"})
        assert ws2.receive_json() == {"type": "pong"}
        ws1.__exit__(None, None, None)

        # Alice must still be listed online after old socket closes
        users = {u["user_id"]: u["online"] for u in client.get("/api/users").json()}
        assert users["alice"] is True


def test_sender_id_cannot_be_spoofed(client):
    ta = register(client, "alice").json()["token"]
    tb = register(client, "bob").json()["token"]
    with client.websocket_connect(f"/ws/bob?token={tb}") as wb:
        wb.send_json({"type": "ping"})
        assert wb.receive_json() == {"type": "pong"}
        with client.websocket_connect(f"/ws/alice?token={ta}") as wa:
            presence = wb.receive_json()
            assert presence == {"type": "presence", "user_id": "alice", "online": True}
            wa.send_json({"type": "message", "recipient_id": "bob",
                          "sender_id": "mallory", "payload": "x"})
            msg = wb.receive_json()
            assert msg["sender_id"] == "alice"
            receipt = wa.receive_json()
            assert receipt["type"] == "receipt"


def test_logout_invalidates_token_and_rejects_unauthorized(client):
    token = register(client, "alice").json()["token"]

    # Wrong/missing token must be rejected and not disconnect Alice
    bad = client.post("/api/logout", json={"user_id": "alice", "token": "wrong"})
    assert bad.status_code == 401

    ok = client.post("/api/logout", json={"user_id": "alice", "token": token})
    assert ok.status_code == 200

    # Reusing invalidated token must fail
    again = client.post("/api/logout", json={"user_id": "alice", "token": token})
    assert again.status_code == 401

    with client.websocket_connect(f"/ws/alice?token={token}") as ws:
        with pytest.raises(Exception):
            ws.receive_json()


def test_delete_account(client):
    ta = register(client, "alice").json()["token"]
    tb = register(client, "bob").json()["token"]

    bad = client.post("/api/delete-account", json={"user_id": "alice", "password": "nope1"})
    assert bad.status_code == 401

    with client.websocket_connect(f"/ws/bob?token={tb}") as wb:
        wb.send_json({"type": "ping"})
        assert wb.receive_json() == {"type": "pong"}

        ok = client.post("/api/delete-account", json={"user_id": "alice", "password": "secret123"})
        assert ok.status_code == 200
        event = wb.receive_json()
        assert event == {"type": "user_deleted", "user_id": "alice"}

    assert client.get("/api/check/alice").json()["available"] is True
    assert client.get("/api/keys/alice").status_code == 404
    with client.websocket_connect(f"/ws/alice?token={ta}") as wa:
        with pytest.raises(Exception):
            wa.receive_json()
