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
