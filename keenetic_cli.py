#!/usr/bin/env python3
"""Постоянный SSH/CLI-транспорт Keenetic для BlockBoard.

Пароль передаётся sshpass только через переменную окружения SSHPASS. Команды
выполняются в интерактивном PTY; одна SSH-сессия переиспользуется всем процессом.
"""
from collections import Counter
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import threading
import time


class KeeneticCLIError(Exception):
    pass


class KeeneticCLI:
    ACL = "BlockBoard"
    LAN_IFACE = "Bridge0"
    PROMPT = r"\(config[^)\r\n]*\)[>#]?\s*"
    INITIAL_PROMPT = r"\(config\)[>#]?\s*"
    ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

    def __init__(self, host, user, password, timeout=30,
                 digest_get=None, digest_set=None, known_hosts=None):
        self.host = host
        self.user = user
        self.password = password
        self.timeout = timeout
        self.digest_get = digest_get or (lambda: "")
        self.digest_set = digest_set or (lambda value: None)
        self.known_hosts = known_hosts or os.environ.get(
            "BB_SSH_KNOWN_HOSTS", "/data/keenetic_known_hosts")
        self.child = None
        self._lock = threading.RLock()

    # ---------------------------------------------------------- SSH / CLI

    def _connect(self):
        if self.child is not None and self.child.isalive():
            return
        self.close()
        try:
            import pexpect
        except ImportError as exc:
            raise KeeneticCLIError("для SSH/CLI требуется Python-пакет pexpect") from exc
        Path(self.known_hosts).parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["SSHPASS"] = self.password
        args = [
            "-e", "ssh", "-tt", "-o", "BatchMode=no",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3", f"{self.user}@{self.host}",
        ]
        try:
            child = pexpect.spawn("sshpass", args, env=env, encoding="utf-8",
                                  timeout=self.timeout)
            child.setwinsize(60, 200)
            index = child.expect([self.INITIAL_PROMPT, pexpect.EOF, pexpect.TIMEOUT],
                                 timeout=self.timeout)
            if index != 0:
                detail = self._clean(child.before)[-500:]
                child.close(force=True)
                raise KeeneticCLIError(f"SSH-вход или CLI prompt не подтверждены: {detail}")
            self.child = child
        except KeeneticCLIError:
            raise
        except Exception as exc:
            self.close()
            raise KeeneticCLIError(f"SSH/CLI Keenetic недоступен: {exc}") from exc

    def close(self):
        child, self.child = self.child, None
        if child is None:
            return
        try:
            if child.isalive():
                child.sendline("exit")
                child.expect(pexpect_eof(), timeout=3)
        except Exception:
            pass
        try:
            child.close(force=True)
        except Exception:
            pass

    def _clean(self, text):
        return self.ANSI.sub("", text or "").replace("\r", "")

    def _command(self, text, timeout=None):
        """Выполнить команду и дождаться prompt; после таймаута сессия закрывается."""
        with self._lock:
            self._connect()
            child = self.child
            try:
                child.sendline(text)
                import pexpect
                index = child.expect([self.PROMPT, pexpect.EOF, pexpect.TIMEOUT],
                                     timeout=timeout or self.timeout)
            except Exception as exc:
                self.close()
                raise KeeneticCLIError(f"SSH/CLI команда прервана: {text}: {exc}") from exc
            output = self._clean(child.before)
            if index != 0:
                self.close()
                raise KeeneticCLIError(
                    f"SSH/CLI команда не завершилась: {text}: {output[-500:]}")
            if re.search(r"Command::\w+ error\[", output):
                raise KeeneticCLIError(f"Keenetic отклонил команду {text}: {output[-500:]}")
            return output

    def _acl_commands(self, commands):
        if not commands:
            return
        self._command(f"access-list {self.ACL}")
        try:
            for command in commands:
                self._command(command)
        finally:
            self._command("exit")

    # ---------------------------------------------------------- show / parse

    def show_version(self):
        output = self._command("show version")
        values = {}
        for line in output.splitlines():
            match = re.match(r"\s*([\w-]+):\s*(.*?)\s*$", line)
            if match:
                values[match.group(1)] = match.group(2)
        return (f"NDMS {values.get('title', '?')} "
                f"(релиз {values.get('release', '?')}), SSH/CLI")

    def config_state(self):
        output = self._command("show last-change")
        result, fail_safe = {}, {}
        in_fail_safe = False
        for line in output.splitlines():
            match = re.match(r"^(\s*)([\w-]+):\s*(.*?)\s*$", line)
            if not match:
                continue
            indent, key, value = len(match.group(1)), match.group(2), match.group(3)
            if key == "fail-safe":
                in_fail_safe = True
                continue
            target = fail_safe if in_fail_safe and indent > 8 else result
            if key in ("unsaved", "rollback", "blocked", "easyconfig"):
                target[key] = value.lower() == "yes"
            elif key == "time-left":
                try:
                    target[key] = int(value)
                except ValueError:
                    target[key] = value
            else:
                target[key] = value
        result["fail-safe"] = fail_safe
        return result

    def _running_config(self):
        output = self._command("show running-config")
        lines = []
        for line in output.splitlines():
            if line.strip() in ("show running-config", "(config)", "(config)>"):
                continue
            lines.append(line.rstrip())
        return "\n".join(lines) + "\n"

    @staticmethod
    def _meaningful(config):
        return [line.rstrip() for line in config.splitlines()
                if line.strip() and not line.lstrip().startswith("!")]

    @classmethod
    def _digest(cls, config):
        payload = "\n".join(cls._meaningful(config)).encode()
        return hashlib.sha256(payload).hexdigest()

    def _running_digest(self):
        return self._digest(self._running_config())

    def configuration_matches(self):
        """Сравнить running-config с digest последнего подтверждённого save.

        CLI KN-3812 не предоставляет startup-config для чтения. Digest хранится
        в SQLite BlockBoard и обновляется только после журнала `configuration saved`
        и двух чистых fail-safe проверок. Пустой digest означает «не подтверждено».
        """
        expected = self.digest_get()
        return bool(expected) and expected == self._running_digest()

    def has_unsaved_changes(self):
        state = self.config_state()
        if (state.get("fail-safe") or {}).get("unsaved"):
            return True
        return not self.configuration_matches()

    # ---------------------------------------------------------- ACL

    def _acl_rules(self):
        rules, in_acl = [], False
        for line in self._running_config().splitlines():
            stripped = line.strip()
            if not line[:1].isspace():
                if in_acl:
                    break
                if stripped == f"access-list {self.ACL}":
                    in_acl = True
                continue
            if not in_acl:
                continue
            parts = stripped.split()
            if len(parts) != 6 or parts[0] not in ("deny", "permit") or parts[1] != "ip":
                continue
            rules.append({
                "acl": self.ACL, "action": parts[0], "protocol": parts[1],
                "source": parts[2], "source-mask": parts[3],
                "destination": parts[4], "destination-mask": parts[5],
            })
        return rules

    @staticmethod
    def _rule(indicator, action="deny", no=False):
        rule = {
            "acl": KeeneticCLI.ACL, "action": action, "protocol": "ip",
            "source": "0.0.0.0", "source-mask": "0.0.0.0",
            "destination": indicator,
            "destination-mask": "255.255.255.255" if indicator != "0.0.0.0" else "0.0.0.0",
        }
        if no:
            rule["no"] = True
        return rule

    @staticmethod
    def _delete_acl_rule(rule):
        result = dict(rule)
        result["no"] = True
        return result

    @staticmethod
    def _rule_command(rule):
        prefix = "no " if rule.get("no") else ""
        return (f"{prefix}{rule['action']} ip {rule['source']} {rule['source-mask']} "
                f"{rule['destination']} {rule['destination-mask']}")

    def _acl_state(self):
        denies, permit_all = {}, None
        for rule in self._acl_rules():
            if (rule.get("protocol") != "ip" or rule.get("source") != "0.0.0.0"
                    or rule.get("source-mask") != "0.0.0.0"):
                continue
            destination = rule.get("destination", "")
            mask = rule.get("destination-mask")
            if rule.get("action") == "deny" and mask == "255.255.255.255":
                try:
                    denies[str(ipaddress.ip_address(destination))] = rule
                except ValueError:
                    continue
            elif (rule.get("action") == "permit" and destination == "0.0.0.0"
                    and mask == "0.0.0.0"):
                permit_all = rule
        return denies, permit_all

    def _ensure_attached(self):
        config = self._running_config()
        start = config.find(f"interface {self.LAN_IFACE}")
        if start < 0:
            raise KeeneticCLIError(f"интерфейс {self.LAN_IFACE} не найден на роутере")
        end = config.find("\n!", start)
        block = config[start:end if end > 0 else len(config)]
        if f"ip access-group {self.ACL} in" in block:
            return False
        self._command(f"interface {self.LAN_IFACE}")
        try:
            self._command(f"ip access-group {self.ACL} in")
        finally:
            self._command("exit")
        return True

    def reconcile_acl(self, ips, save=True):
        with self._lock:
            attached = self._ensure_attached()
            current, permit_all = self._acl_state()
            desired = {str(ipaddress.ip_address(ip)) for ip in ips}
            to_add = sorted(desired - set(current))
            to_remove = [rule for ip, rule in current.items() if ip not in desired]
            rules = []
            if to_add and permit_all:
                rules.append(self._delete_acl_rule(permit_all))
            rules.extend(self._delete_acl_rule(rule) for rule in to_remove)
            rules.extend(self._rule(ip) for ip in to_add)
            if to_add or not permit_all:
                rules.append(self._rule("0.0.0.0", "permit"))
            changed = attached or bool(rules)
            if rules:
                self._acl_commands([self._rule_command(rule) for rule in rules])
            if save and (changed or self.has_unsaved_changes()):
                self.save_config()
            return changed

    # ---------------------------------------------------------- save / fail-safe

    @staticmethod
    def _config_log_lines(output):
        return [line for line in output.splitlines()
                if "StartupConfig" in line or "ConfigStorage" in line]

    def _new_config_log_lines(self, previous):
        remaining = previous.copy()
        new = []
        for line in self._config_log_lines(self._command("show log 100 once")):
            if remaining[line]:
                remaining[line] -= 1
            else:
                new.append(line)
        return new

    @staticmethod
    def _clean_fail_safe(state):
        fail_safe = state.get("fail-safe") or {}
        if fail_safe.get("rollback"):
            raise KeeneticCLIError(f"роутер сообщил rollback: {fail_safe}")
        try:
            time_left = float(fail_safe.get("time-left") or 0)
        except (TypeError, ValueError):
            time_left = -1
        return fail_safe.get("unsaved") is False and time_left == 0

    def save_config(self, timeout=45, poll_interval=0.5):
        """Подтвердить save новыми syslog-строками, затем остановить fail-safe."""
        with self._lock:
            deadline = time.monotonic() + timeout
            previous = Counter(self._config_log_lines(self._command("show log 100 once")))
            self._command("system configuration save")
            saved = False
            while not saved:
                state = self.config_state()
                self._clean_fail_safe(state)
                new_lines = self._new_config_log_lines(previous)
                lowered = [line.lower() for line in new_lines]
                started = any("startupconfig: saving (cli)" in line for line in lowered)
                finished = any("startupconfig: configuration saved" in line for line in lowered)
                saved = started and finished
                if not saved and time.monotonic() >= deadline:
                    try:
                        self._command("system configuration fail-safe commit")
                    finally:
                        raise KeeneticCLIError(
                            f"сохранение startup-config не подтверждено журналом за {timeout} с")
                if not saved:
                    time.sleep(poll_interval)

            saved_digest = self._running_digest()
            self._command("system configuration fail-safe commit")
            confirmed = False
            while True:
                state = self.config_state()
                if self._clean_fail_safe(state):
                    if confirmed:
                        break
                    confirmed = True
                else:
                    confirmed = False
                if time.monotonic() >= deadline:
                    raise KeeneticCLIError(
                        f"fail-safe не остановлен за {timeout} с: {state.get('fail-safe')}")
                time.sleep(poll_interval)
            if self._running_digest() != saved_digest:
                raise KeeneticCLIError("running-config изменился во время сохранения")
            self.digest_set(saved_digest)
            return state

    # ---------------------------------------------------------- DNS hosts

    def block_domain(self, domain, save=True):
        self._command(f"ip host {domain} 0.0.0.0")
        if save:
            self.save_config()

    def unblock_domain(self, domain, save=True):
        self._command(f"no ip host {domain}")
        if save:
            self.save_config()

    def static_hosts(self):
        hosts = {}
        for line in self._running_config().splitlines():
            if line[:1].isspace():
                continue
            parts = line.strip().split()
            if len(parts) == 4 and parts[:2] == ["ip", "host"]:
                hosts.setdefault(parts[2].lower(), []).append(parts[3])
        return hosts


def pexpect_eof():
    """Ленивый EOF для close(), чтобы импорт модуля не требовал pexpect."""
    import pexpect
    return pexpect.EOF
