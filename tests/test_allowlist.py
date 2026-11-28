import json
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app


def request(port, token, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data,
        headers={"Content-Type": "application/json", "Cookie": f"bb_session={token}"},
        method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@contextmanager
def running_server(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "blockboard.db"))
    monkeypatch.setattr(app, "send_gelf", lambda *args, **kwargs: None)
    monkeypatch.setattr(app, "apply_block", lambda *args, **kwargs: (True, "test block"))
    monkeypatch.setattr(app, "apply_unblock", lambda *args, **kwargs: (True, "test unblock"))
    token = "allowlist-test-session"
    monkeypatch.setitem(app.SESSIONS, token, time.time() + 3600)
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, token
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_default_allowlist_matches_cidr_and_subdomains(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "blockboard.db"))
    con = app.db()
    assert app.allowlist_match(con, "192.168.1.137", "ip")["source"] == "protected"
    assert app.allowlist_match(con, "10.20.30.40", "ip")["source"] == "protected"
    assert app.allowlist_match(con, "graylog.apps.monitoring.test", "domain")["indicator"] == "monitoring.test"
    assert app.allowlist_match(con, "dc.arsentyev.local", "domain")["indicator"] == "arsentyev.local"
    assert app.allowlist_match(con, "203.0.113.10", "ip") is None
    assert app.allowlist_match(con, "evil.example.com", "domain") is None
    con.close()


def test_parse_allowlist_rule_normalizes_network():
    assert app.parse_allowlist_rule(" 192.168.1.10/24 ") == ("192.168.1.0/24", "network")
    assert app.parse_allowlist_rule("Example.COM") == ("example.com", "domain")
    assert app.parse_allowlist_rule("203.0.113.7") == ("203.0.113.7", "ip")
    assert app.parse_allowlist_rule("не индикатор") == (None, None)


def test_manual_allowlist_rejects_block_and_can_be_removed(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        status, created = request(port, token, "/api/allowlist", {
            "indicator": "198.51.100.15/24", "note": "тестовая подсеть"})
        assert status == 200 and created["ok"]
        assert created["indicator"] == "198.51.100.0/24"

        status, rejected = request(port, token, "/api/blocks", {
            "indicator": "198.51.100.8", "reason": "должен быть пропущен"})
        assert status == 409
        assert rejected["code"] == "allowlisted"
        assert not rejected["ok"]

        status, deleted = request(
            port, token, f"/api/allowlist/{created['id']}/delete", {})
        assert status == 200 and deleted["ok"]

        status, accepted = request(port, token, "/api/blocks", {
            "indicator": "198.51.100.8", "reason": "после удаления исключения"})
        assert status == 200 and accepted["ok"]


def test_protected_allowlist_rule_cannot_be_deleted(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        status, data = request(port, token, "/api/allowlist")
        assert status == 200
        protected = next(rule for rule in data["allowlist"] if rule["source"] == "protected")
        status, result = request(
            port, token, f"/api/allowlist/{protected['id']}/delete", {})
        assert status == 409
        assert "нельзя удалить" in result["error"]


def test_false_positive_unblock_prevents_future_reblock(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        indicator = "203.0.113.44"
        status, blocked = request(port, token, "/api/blocks", {
            "indicator": indicator, "reason": "проверка FP"})
        assert status == 200 and blocked["ok"]

        status, result = request(
            port, token, f"/api/blocks/{blocked['id']}/unblock",
            {"verdict": "false_positive", "note": "легитимный сервис"})
        assert status == 200 and result["ok"] and result["allowlisted"]

        status, rules = request(port, token, "/api/allowlist")
        fp = next(rule for rule in rules["allowlist"] if rule["indicator"] == indicator)
        assert fp["source"] == "false-positive"
        assert fp["note"] == "легитимный сервис"

        status, rejected = request(port, token, "/api/blocks", {
            "indicator": indicator, "source": "feedpipe:test"})
        assert status == 409
        assert rejected["code"] == "allowlisted"


def test_regular_unblock_does_not_create_exception(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        indicator = "203.0.113.45"
        _, blocked = request(port, token, "/api/blocks", {"indicator": indicator})
        status, result = request(
            port, token, f"/api/blocks/{blocked['id']}/unblock", {})
        assert status == 200 and result["ok"] and not result["allowlisted"]

        status, accepted = request(port, token, "/api/blocks", {"indicator": indicator})
        assert status == 200 and accepted["ok"]


def test_preview_is_read_only_and_does_not_call_executor(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        _, blocks_before = request(port, token, "/api/blocks")
        _, history_before = request(port, token, "/api/history")

        def unexpected_executor(*args, **kwargs):
            raise AssertionError("предпросмотр не должен обращаться к роутеру")

        monkeypatch.setattr(app, "apply_block", unexpected_executor)
        status, preview = request(port, token, "/api/blocks/preview", {
            "indicator": "evil.example.com", "ttl_hours": 24})
        assert status == 200
        assert preview["ok"] and preview["can_block"]
        assert preview["itype"] == "domain"
        assert preview["mode"] == "dryrun"

        _, blocks_after = request(port, token, "/api/blocks")
        _, history_after = request(port, token, "/api/history")
        assert blocks_after["blocks"] == blocks_before["blocks"]
        assert history_after["history"] == history_before["history"]


def test_preview_reports_allowlist_without_creating_block(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        status, preview = request(port, token, "/api/blocks/preview", {
            "indicator": "graylog.apps.monitoring.test"})
        assert status == 200
        assert preview["ok"] and not preview["can_block"]
        assert preview["code"] == "allowlisted"
        assert preview["rule"]["indicator"] == "monitoring.test"

        _, blocks = request(port, token, "/api/blocks")
        assert blocks["blocks"] == []


def test_preview_reports_duplicate(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        indicator = "203.0.113.77"
        _, blocked = request(port, token, "/api/blocks", {"indicator": indicator})
        assert blocked["ok"]
        status, preview = request(port, token, "/api/blocks/preview", {
            "indicator": indicator})
        assert status == 200
        assert preview["ok"] and not preview["can_block"]
        assert preview["code"] == "duplicate"


def test_indicator_details_are_read_only(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        monkeypatch.setattr(app, "GL_WEB_URL", "https://graylog.example.test")
        indicator = "203.0.113.88"
        _, created = request(port, token, "/api/blocks", {
            "indicator": indicator, "reason": "карточка IOC", "source": "feedpipe:test"})
        _, blocks_before = request(port, token, "/api/blocks")
        _, history_before = request(port, token, "/api/history")

        status, details = request(port, token, f"/api/indicator/{created['id']}")
        assert status == 200 and details["ok"]
        assert details["current"]["indicator"] == indicator
        assert details["current"]["active"] is True
        assert details["current"]["source"] == "feedpipe:test"
        assert details["current"]["reason"] == "карточка IOC"
        assert len(details["lifecycle"]) == 1
        assert [event["action"] for event in details["history"]] == ["block"]
        assert details["graylog_url"].startswith("https://graylog.example.test/search?")
        assert "indicator%3A%22" in details["graylog_url"]
        assert "host.containers.internal" not in details["graylog_url"]
        assert details["allowlist"] is None

        _, blocks_after = request(port, token, "/api/blocks")
        _, history_after = request(port, token, "/api/history")
        assert blocks_after["blocks"] == blocks_before["blocks"]
        assert history_after["history"] == history_before["history"]


def test_indicator_details_include_false_positive(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        indicator = "203.0.113.89"
        _, created = request(port, token, "/api/blocks", {"indicator": indicator})
        _, unblocked = request(port, token, f"/api/blocks/{created['id']}/unblock", {
            "verdict": "false_positive", "note": "разобрано"})
        assert unblocked["allowlisted"]

        status, details = request(port, token, f"/api/indicator/{created['id']}")
        assert status == 200
        assert details["current"]["active"] is False
        assert details["allowlist"]["source"] == "false-positive"
        assert details["allowlist"]["note"] == "разобрано"
        actions = {event["action"] for event in details["history"]}
        assert {"block", "unblock", "false-positive"} <= actions


def test_indicator_details_unknown_id_returns_404(tmp_path, monkeypatch):
    with running_server(tmp_path, monkeypatch) as (port, token):
        status, result = request(port, token, "/api/indicator/999999")
        assert status == 404
        assert not result["ok"]
