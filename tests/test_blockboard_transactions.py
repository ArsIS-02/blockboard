import json
import sqlite3
import sys
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app
import feedpipe


def test_post_commits_pending_before_executor(tmp_path, monkeypatch):
    """Сетевой executor не должен работать внутри write-транзакции SQLite."""
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "blockboard.db"))
    token = "test-session"
    monkeypatch.setitem(app.SESSIONS, token, time.time() + 3600)

    def fake_apply(con, indicator, itype, save=True):
        assert not con.in_transaction, "pending-запись не закоммичена до apply_block"
        time.sleep(0.05)  # даём второму HTTP-запросу выполняться конкурентно
        return True, "test executor"

    monkeypatch.setattr(app, "apply_block", fake_apply)
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    barrier = threading.Barrier(3)
    responses = []
    failures = []

    def post(indicator):
        try:
            barrier.wait(timeout=5)
            body = json.dumps({"indicator": indicator, "reason": "transaction test"}).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}/api/blocks",
                data=body,
                headers={"Content-Type": "application/json", "Cookie": f"bb_session={token}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                responses.append((response.status, json.loads(response.read())))
        except Exception as exc:
            failures.append(exc)

    threads = [threading.Thread(target=post, args=(indicator,))
               for indicator in ("203.0.113.10", "203.0.113.11")]
    try:
        for worker in threads:
            worker.start()
        barrier.wait(timeout=5)
        for worker in threads:
            worker.join(timeout=10)
        assert not failures
        assert len(responses) == 2
        assert all(status == 200 and body["ok"] for status, body in responses)
        con = sqlite3.connect(app.DB_PATH)
        rows = con.execute(
            "SELECT indicator, active, status FROM blocks ORDER BY indicator"
        ).fetchall()
        con.close()
        assert rows == [("203.0.113.10", 1, "active"), ("203.0.113.11", 1, "active")]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_executor_calls_are_serialized(tmp_path, monkeypatch):
    """Общая RCI-сессия Keenetic используется только одним потоком за раз."""
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "blockboard.db"))
    con = app.db()
    guard = threading.Lock()
    state = {"current": 0, "maximum": 0}
    barrier = threading.Barrier(3)
    failures = []

    class FakeKeenetic:
        def block_domain(self, domain, save=True):
            with guard:
                state["current"] += 1
                state["maximum"] = max(state["maximum"], state["current"])
            time.sleep(0.05)
            with guard:
                state["current"] -= 1

    monkeypatch.setattr(app, "get_executor", lambda con: (FakeKeenetic(), "keenetic"))

    def block(domain):
        try:
            barrier.wait(timeout=5)
            ok, _ = app.apply_block(con, domain, "domain")
            assert ok
        except Exception as exc:
            failures.append(exc)

    threads = [threading.Thread(target=block, args=(domain,))
               for domain in ("one.example.com", "two.example.com")]
    for worker in threads:
        worker.start()
    barrier.wait(timeout=5)
    for worker in threads:
        worker.join(timeout=5)
    con.close()
    assert not failures
    assert state["maximum"] == 1


def test_feedpipe_uses_configured_http_timeout(monkeypatch):
    observed = {}

    class Response:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b"{}"

    class Opener:
        def open(self, request, timeout):
            observed["timeout"] = timeout
            return Response()

    monkeypatch.setattr(feedpipe, "HTTP_TIMEOUT", 123)
    client = feedpipe.BB()
    client.opener = Opener()
    status, _ = client._req("/api/blocks")
    assert status == 200
    assert observed["timeout"] == 123



def _fake_keenetic(monkeypatch, rules=()):
    client = app.Keenetic("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(client, "_ensure_attached", lambda: False)
    monkeypatch.setattr(client, "_acl_rules", lambda: list(rules))
    return client


def test_acl_noop_does_not_write_or_save(monkeypatch):
    rules = [app.Keenetic._rule("203.0.113.10"),
             app.Keenetic._rule("0.0.0.0", "permit")]
    client = _fake_keenetic(monkeypatch, rules)
    writes = []
    saves = []
    monkeypatch.setattr(client, "rci", lambda *commands: writes.append(commands))
    monkeypatch.setattr(client, "has_unsaved_changes", lambda: False)
    monkeypatch.setattr(client, "save_config", lambda: saves.append(True))

    assert client.reconcile_acl(["203.0.113.10"], save=True) is False
    assert writes == []
    assert saves == []


def test_acl_applies_only_delta_and_keeps_permit_all_last(monkeypatch):
    existing = app.Keenetic._rule("203.0.113.10")
    permit_all = app.Keenetic._rule("0.0.0.0", "permit")
    client = _fake_keenetic(monkeypatch, [existing, permit_all])
    writes = []
    saves = []
    monkeypatch.setattr(client, "rci", lambda *commands: writes.append(commands))
    monkeypatch.setattr(client, "save_config", lambda: saves.append(True))

    assert client.reconcile_acl(["203.0.113.10", "203.0.113.11"], save=True) is True
    assert len(writes) == 1
    commands = list(writes[0])
    assert commands == [
        app.Keenetic._delete_acl_rule(permit_all),
        {"access-list": [app.Keenetic._rule("203.0.113.11")]},
        {"access-list": [app.Keenetic._rule("0.0.0.0", "permit")]},
    ]
    assert app.Keenetic._delete_acl_rule(existing) not in commands
    assert commands[-1]["access-list"][0]["action"] == "permit"
    assert saves == [True]


def test_save_config_waits_for_async_save_before_commit(monkeypatch):
    client = app.Keenetic("192.0.2.1", "admin", "test-password")
    writes = []
    states = iter([
        {"fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}},
        {"fail-safe": {"unsaved": True, "time-left": 178, "rollback": False}},
        {"fail-safe": {"unsaved": True, "time-left": 176, "rollback": False}},
        {"fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}},
        {"fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}},
    ])
    matches = iter([False, True, True, True, True])
    sleeps = []
    monkeypatch.setattr(client, "rci", lambda *commands: writes.append(commands))
    monkeypatch.setattr(client, "config_state", lambda: next(states))
    monkeypatch.setattr(client, "configuration_matches", lambda: next(matches))
    monkeypatch.setattr(app.time, "sleep", sleeps.append)

    state = client.save_config(timeout=5, poll_interval=0.25)
    assert state["fail-safe"]["unsaved"] is False
    assert writes == [
        ({"system": {"configuration": {"save": {}}}},),
        ({"system": {"configuration": {"fail-safe": {"commit": {}}}}},),
    ]
    assert sleeps == [0.25, 0.25, 0.25]


def test_save_config_rejects_unconfirmed_timeout(monkeypatch):
    import pytest

    client = app.Keenetic("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(client, "rci", lambda *commands: None)
    monkeypatch.setattr(client, "config_state", lambda: {
        "fail-safe": {"unsaved": True, "time-left": 120, "rollback": False}})
    monkeypatch.setattr(client, "configuration_matches", lambda: False)
    with pytest.raises(app.KeeneticError, match="не подтверждено"):
        client.save_config(timeout=0, poll_interval=0)


def test_save_config_rejects_rollback(monkeypatch):
    import pytest

    client = app.Keenetic("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(client, "rci", lambda *commands: None)
    monkeypatch.setattr(client, "config_state", lambda: {
        "fail-safe": {"unsaved": True, "time-left": 1, "rollback": True}})
    with pytest.raises(app.KeeneticError, match="rollback"):
        client.save_config(timeout=5, poll_interval=0)


def test_reconcile_router_saves_once_for_whole_batch(monkeypatch):
    monkeypatch.setattr(app, "reconcile_domains", lambda con, client: (2, 1))

    def fake_sync(con, client, save=True):
        assert save is False
        return True, "keenetic: ACL обновлён", True

    monkeypatch.setattr(app, "sync_router_acl", fake_sync)
    saves = []

    class Client:
        def has_unsaved_changes(self):
            raise AssertionError("при изменениях повторный запрос состояния не нужен")

        def save_config(self):
            saves.append(True)

    added, removed, detail, changed = app.reconcile_router(None, Client(), save=True)
    assert (added, removed, changed) == (2, 1, True)
    assert saves == [True]
    assert "startup-config сохранён" in detail


def test_reconcile_router_finishes_previous_unsaved_batch(monkeypatch):
    monkeypatch.setattr(app, "reconcile_domains", lambda con, client: (0, 0))
    monkeypatch.setattr(app, "sync_router_acl",
                        lambda con, client, save=True: (True, "ACL совпадает", False))
    saves = []

    class Client:
        def has_unsaved_changes(self):
            return True

        def save_config(self):
            saves.append(True)

    _, _, detail, changed = app.reconcile_router(None, Client(), save=True)
    assert changed is False
    assert saves == [True]
    assert "startup-config сохранён" in detail


def test_reconcile_router_clean_noop_does_not_save(monkeypatch):
    monkeypatch.setattr(app, "reconcile_domains", lambda con, client: (0, 0))
    monkeypatch.setattr(app, "sync_router_acl",
                        lambda con, client, save=True: (True, "ACL совпадает", False))
    saves = []

    class Client:
        def has_unsaved_changes(self):
            return False

        def save_config(self):
            saves.append(True)

    _, _, detail, changed = app.reconcile_router(None, Client(), save=True)
    assert changed is False
    assert saves == []
    assert "сохранение не требуется" in detail


def test_post_saves_by_default_and_honors_defer_save(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "blockboard.db"))
    token = "test-session-save-default"
    monkeypatch.setitem(app.SESSIONS, token, time.time() + 3600)
    save_flags = []

    def fake_apply(con, indicator, itype, save=True):
        save_flags.append(save)
        return True, "test executor"

    monkeypatch.setattr(app, "apply_block", fake_apply)
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for body in ({"indicator": "203.0.113.20"},
                     {"indicator": "203.0.113.21", "defer_save": True}):
            req = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}/api/blocks",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json", "Cookie": f"bb_session={token}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                assert response.status == 200
                assert json.loads(response.read())["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert save_flags == [True, False]



def test_configuration_matches_ignores_comments_and_compares_meaningful_lines(monkeypatch):
    client = app.Keenetic("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(client, "auth", lambda: None)
    startup = b"! saved at 12:00\r\nip address 192.0.2.1\r\n"
    running = b"! read at 12:01\nip address 192.0.2.1\n"
    monkeypatch.setattr(client, "_req", lambda path: (
        200, {}, startup if path.endswith("startup-config.txt") else running))
    assert client.configuration_matches() is True
    monkeypatch.setattr(client, "_req", lambda path: (
        200, {}, startup if path.endswith("startup-config.txt")
        else running + b"deny ip 203.0.113.1 any\n"))
    assert client.configuration_matches() is False


def test_unsaved_detection_covers_false_fail_safe_with_different_configs(monkeypatch):
    client = app.Keenetic("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(client, "config_state", lambda: {
        "fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}})
    monkeypatch.setattr(client, "configuration_matches", lambda: False)
    assert client.has_unsaved_changes() is True
