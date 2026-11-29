import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app
from keenetic_cli import KeeneticCLI, KeeneticCLIError


RUNNING_CONFIG = """! comment
access-list Other
    deny ip 0.0.0.0 0.0.0.0 198.51.100.1 255.255.255.255
!
access-list BlockBoard
    deny ip 0.0.0.0 0.0.0.0 203.0.113.10 255.255.255.255
    permit ip 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0
!
interface Bridge0
    ip access-group BlockBoard in
!
ip host One.Example.com 0.0.0.0
ip host one.example.com 192.0.2.10
"""


def client(monkeypatch, config=RUNNING_CONFIG):
    result = KeeneticCLI("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(result, "_running_config", lambda: config)
    return result


def test_running_config_parsers_are_scoped_to_blockboard(monkeypatch):
    instance = client(monkeypatch)
    denies, permit = instance._acl_state()
    assert list(denies) == ["203.0.113.10"]
    assert permit["destination"] == "0.0.0.0"
    assert instance.static_hosts() == {"one.example.com": ["0.0.0.0", "192.0.2.10"]}
    assert instance._ensure_attached() is False


def test_config_state_types_and_fail_safe(monkeypatch):
    instance = client(monkeypatch)
    monkeypatch.setattr(instance, "_command", lambda command: """
             date: Sun, 29 Nov 2026 09:47:30 GMT
            agent: cli
       easyconfig: no
        fail-safe:
               action: reboot
              unsaved: no
            time-left: 0
             rollback: no
              blocked: no
""")
    assert instance.config_state() == {
        "date": "Sun, 29 Nov 2026 09:47:30 GMT", "agent": "cli", "easyconfig": False,
        "fail-safe": {"action": "reboot", "unsaved": False, "time-left": 0,
                      "rollback": False, "blocked": False},
    }


def test_acl_applies_only_delta_and_keeps_permit_last(monkeypatch):
    instance = client(monkeypatch)
    commands = []
    monkeypatch.setattr(instance, "_acl_commands", commands.append)
    monkeypatch.setattr(instance, "has_unsaved_changes", lambda: False)
    monkeypatch.setattr(instance, "save_config", lambda: None)
    assert instance.reconcile_acl(["203.0.113.10", "203.0.113.11"], save=True) is True
    assert commands == [[
        "no permit ip 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0",
        "deny ip 0.0.0.0 0.0.0.0 203.0.113.11 255.255.255.255",
        "permit ip 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0",
    ]]


def test_acl_clean_noop_does_not_write_or_save(monkeypatch):
    instance = client(monkeypatch)
    writes, saves = [], []
    monkeypatch.setattr(instance, "_acl_commands", writes.append)
    monkeypatch.setattr(instance, "has_unsaved_changes", lambda: False)
    monkeypatch.setattr(instance, "save_config", lambda: saves.append(True))
    assert instance.reconcile_acl(["203.0.113.10"], save=True) is False
    assert writes == []
    assert saves == []


def test_domain_commands_use_verified_cli_syntax(monkeypatch):
    instance = client(monkeypatch)
    commands = []
    monkeypatch.setattr(instance, "_command", lambda command: commands.append(command) or "")
    monkeypatch.setattr(instance, "save_config", lambda: None)
    instance.block_domain("bad.example.com")
    instance.unblock_domain("bad.example.com")
    assert commands == ["ip host bad.example.com 0.0.0.0", "no ip host bad.example.com"]


def test_save_waits_for_new_log_lines_then_commits_and_stores_digest(monkeypatch):
    stored = []
    instance = KeeneticCLI("192.0.2.1", "admin", "test-password",
                           digest_set=stored.append)
    commands = []
    logs = iter([
        "I [Nov 29 15:00:00] ndm: Core::System::StartupConfig: configuration saved. ",
        "I [Nov 29 15:00:00] ndm: Core::System::StartupConfig: configuration saved. ",
        "I [Nov 29 16:00:00] ndm: Core::System::StartupConfig: saving (cli). ",
        "I [Nov 29 15:00:00] ndm: Core::System::StartupConfig: configuration saved. \n"
        "I [Nov 29 16:00:00] ndm: Core::System::StartupConfig: saving (cli). \n"
        "I [Nov 29 16:00:05] ndm: Core::System::StartupConfig: configuration saved. ",
    ])
    states = iter([
        {"fail-safe": {"unsaved": True, "time-left": 180, "rollback": False}},
        {"fail-safe": {"unsaved": True, "time-left": 178, "rollback": False}},
        {"fail-safe": {"unsaved": True, "time-left": 175, "rollback": False}},
        {"fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}},
        {"fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}},
    ])
    digests = iter(["saved-digest", "saved-digest"])
    monkeypatch.setattr(instance, "_command", lambda command: (
        commands.append(command) or next(logs) if command == "show log 100 once"
        else commands.append(command) or ""))
    monkeypatch.setattr(instance, "config_state", lambda: next(states))
    monkeypatch.setattr(instance, "_running_digest", lambda: next(digests))
    monkeypatch.setattr("keenetic_cli.time.sleep", lambda seconds: None)

    state = instance.save_config(timeout=20, poll_interval=0.25)
    assert state["fail-safe"]["unsaved"] is False
    assert stored == ["saved-digest"]
    assert commands[0] == "show log 100 once"
    assert "system configuration save" in commands
    assert commands[-1] == "system configuration fail-safe commit"


def test_save_timeout_commits_and_does_not_store_digest(monkeypatch):
    stored = []
    instance = KeeneticCLI("192.0.2.1", "admin", "test-password",
                           digest_set=stored.append)
    commands = []
    monkeypatch.setattr(instance, "_command", lambda command: commands.append(command) or "")
    monkeypatch.setattr(instance, "config_state", lambda: {
        "fail-safe": {"unsaved": True, "time-left": 100, "rollback": False}})
    with pytest.raises(KeeneticCLIError, match="не подтверждено"):
        instance.save_config(timeout=0, poll_interval=0)
    assert stored == []
    assert commands[-1] == "system configuration fail-safe commit"


def test_save_rejects_rollback(monkeypatch):
    instance = KeeneticCLI("192.0.2.1", "admin", "test-password")
    monkeypatch.setattr(instance, "_command", lambda command: "")
    monkeypatch.setattr(instance, "config_state", lambda: {
        "fail-safe": {"unsaved": True, "time-left": 1, "rollback": True}})
    with pytest.raises(KeeneticCLIError, match="rollback"):
        instance.save_config(timeout=5, poll_interval=0)


def test_missing_or_changed_saved_digest_requires_save(monkeypatch):
    values = [""]
    instance = KeeneticCLI("192.0.2.1", "admin", "test-password",
                           digest_get=lambda: values[0])
    monkeypatch.setattr(instance, "config_state", lambda: {
        "fail-safe": {"unsaved": False, "time-left": 0, "rollback": False}})
    monkeypatch.setattr(instance, "_running_digest", lambda: "current")
    assert instance.has_unsaved_changes() is True
    values[0] = "current"
    assert instance.has_unsaved_changes() is False
    values[0] = "previous"
    assert instance.has_unsaved_changes() is True


def test_executor_supports_ssh_and_rci_with_distinct_cache_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "blockboard.db"))
    con = app.db()
    app.set_setting(con, "mode", "keenetic")
    app.set_setting(con, "router_host", "192.0.2.1")
    app.set_setting(con, "router_pass", "dGVzdA==")
    app._EXECUTOR_CACHE.update(key=None, client=None)
    try:
        app.set_setting(con, "router_transport", "ssh")
        ssh, mode = app.get_executor(con)
        assert mode == "keenetic" and isinstance(ssh, KeeneticCLI)
        assert app.get_executor(con)[0] is ssh
        app.set_setting(con, "router_transport", "rci")
        rci, _ = app.get_executor(con)
        assert isinstance(rci, app.Keenetic)
        assert rci is not ssh
    finally:
        app._EXECUTOR_CACHE.update(key=None, client=None)
        con.close()
