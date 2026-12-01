"""
Rodada 2026-11-30 (ERP #25): alerta de processo suspeito com contexto.

Na VPS, de 28/11 14:40 a 30/11 ~03h, ~200 dos 235 WARNING do daemon foram
"Processo suspeito: node (PID n) — executável em /tmp", sem dizer QUAL
executável, usuário ou pai. Um xmrig renomeado para /tmp/x/node sairia
idêntico a um build. E a ponte do Council só repassa CRITICAL ou
threat./scan./canary, então nem o "minerador na cmdline" chegava lá.

Cobre:
  * motivo exe_dir traz o caminho; mensagem traz pai, usuário e cmdline;
  * cmdline mascarada (senha/token/credencial em URL);
  * log estruturado leva file_path=exe e extra com pid/ppid/usuário/cmdline;
  * minerador e exe memfd viram CRITICAL, o resto segue WARNING;
  * agregação por executável (mesmo arquivo em vários PIDs = 1 alerta,
    com a contagem no próximo); arquivo trocado, motivo novo, minerador e
    memfd não são juntados.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import time
from unittest.mock import MagicMock, patch

import psutil
import pytest

from ekprotection.logs.models import EventType, LogLevel
from ekprotection.monitor import proc_watcher as pwmod
from ekprotection.monitor.events import ProcEventKind, ProcessEvent
from ekprotection.monitor.manager import (
    _clip_cmdline,
    format_proc_suspicious,
    proc_suspicious_level,
)
from ekprotection.monitor.proc_watcher import ProcWatcher


def _mock_proc(name: str, exe: str, cmdline: list[str] | None = None,
               cpu: float = 0.0, ppid: int = 77, user: str = "hermes") -> MagicMock:
    m = MagicMock(spec=psutil.Process)
    m.name.return_value = name
    m.exe.return_value = exe
    m.cmdline.return_value = cmdline or [name]
    m.create_time.return_value = 1.0
    m.cpu_percent.return_value = cpu
    m.net_connections.return_value = []
    m.ppid.return_value = ppid
    m.username.return_value = user
    m.memory_percent.return_value = 0.0
    return m


@pytest.fixture
def pw() -> ProcWatcher:
    return ProcWatcher(asyncio.Queue(), interval=1.0)


def _check(pw: ProcWatcher, proc: MagicMock, pid: int):
    with patch("psutil.Process", return_value=proc):
        return asyncio.run(pw._check_suspicious(pid))


def _same_file(key=("/tmp/b/node", 1, 2, 3)):
    return patch.object(ProcWatcher, "_exe_identity", staticmethod(lambda pid, exe: key))


# ----------------------------------------------------------------------
# Contexto no motivo e na mensagem
# ----------------------------------------------------------------------

class TestReasonAndMessage:
    def test_exe_dir_reason_has_path(self, pw: ProcWatcher) -> None:
        ev = _check(pw, _mock_proc("node", "/tmp/b/node_modules/.bin/node"), 10)
        assert ev is not None
        assert "executável em /tmp (/tmp/b/node_modules/.bin/node)" in ev.reason
        assert ev.reason_kinds == ("exe_dir",)

    def test_message_has_parent_user_cmdline(self, pw: ProcWatcher) -> None:
        ev = _check(pw, _mock_proc("node", "/tmp/b/node", ["node", "build.js"], ppid=42, user="root"), 11)
        msg = format_proc_suspicious(ev)
        assert "PID 11" in msg and "pai 42" in msg and "usuário root" in msg
        assert "(/tmp/b/node)" in msg and "| cmd: node build.js" in msg

    def test_message_without_metadata_still_ok(self) -> None:
        ev = ProcessEvent(kind=ProcEventKind.SUSPICIOUS, pid=5, name="x", reason="processo sem nome")
        assert format_proc_suspicious(ev) == "Processo suspeito: x (PID 5) — processo sem nome"

    def test_message_shows_aggregated_count(self) -> None:
        ev = ProcessEvent(kind=ProcEventKind.SUSPICIOUS, pid=5, name="x", reason="r", aggregated=3)
        assert "[+3 processo(s) do mesmo executável" in format_proc_suspicious(ev)


class TestCmdlineRedaction:
    @pytest.mark.parametrize("args, expected", [
        (["xmrig", "-o", "stratum+tcp://p:3333", "--pass=abc"], "xmrig -o stratum+tcp://p:3333 --pass=***"),
        (["mysql", "--password", "a b", "db"], "mysql --password *** db"),
        (["app", "--api-key", "XYZ"], "app --api-key ***"),
        (["env", "TOKEN=abc"], "env TOKEN=***"),
        (["x", "--mnemonic=word word"], "x --mnemonic=***"),
        (["curl", "https://bob:s3nh4@h/x"], "curl https://bob:***@h/x"),
        (["node", "build.js"], "node build.js"),
    ])
    def test_redacts(self, args, expected) -> None:
        assert _clip_cmdline(args) == expected

    def test_secret_never_in_message(self, pw: ProcWatcher) -> None:
        ev = _check(pw, _mock_proc("x", "/tmp/x", ["x", "--private-key", "0xdeadbeefcafe"]), 12)
        assert "0xdeadbeefcafe" not in format_proc_suspicious(ev)

    def test_clipped_and_single_line(self) -> None:
        out = _clip_cmdline(["a\nb", "c" * 1000])
        assert "\n" not in out and out.endswith("…") and len(out) <= 301


# ----------------------------------------------------------------------
# Severidade
# ----------------------------------------------------------------------

class TestLevel:
    @pytest.mark.parametrize("kinds, level", [
        (("exe_dir",), LogLevel.WARNING),
        (("cpu",), LogLevel.WARNING),
        (("loader",), LogLevel.WARNING),
        (("mapped",), LogLevel.WARNING),
        (("exe_dir", "miner"), LogLevel.CRITICAL),
        (("memfd",), LogLevel.CRITICAL),
    ])
    def test_level(self, kinds, level) -> None:
        ev = ProcessEvent(kind=ProcEventKind.SUSPICIOUS, pid=1, name="x", reason_kinds=kinds)
        assert proc_suspicious_level(ev) == level

    def test_miner_cmdline_is_critical(self, pw: ProcWatcher) -> None:
        cmd = ["kworker", "-o", "stratum+tcp://pool.x:3333", "-u", "4AbCdEf", "--donate-level=1"]
        ev = _check(pw, _mock_proc("kworker", "/usr/bin/kworker", cmd), 13)
        assert ev is not None and "miner" in ev.reason_kinds
        assert proc_suspicious_level(ev) == LogLevel.CRITICAL


# ----------------------------------------------------------------------
# Log estruturado (vai pro SQLite que a ponte do Council lê)
# ----------------------------------------------------------------------

class TestStructuredLog:
    def _logged(self, ev: ProcessEvent) -> MagicMock:
        from ekprotection.monitor.manager import MonitorManager
        mgr = MonitorManager.__new__(MonitorManager)
        src = MagicMock()
        mgr._log = MagicMock()
        mgr._log.get_source.return_value = src
        mgr._log_event_from(ev)
        return src.event

    def test_fields(self) -> None:
        ev = ProcessEvent(kind=ProcEventKind.SUSPICIOUS, pid=9, name="node", exe="/tmp/b/node",
                          cmdline=["node", "--token", "s"], ppid=3, username="root",
                          reason="executável em /tmp (/tmp/b/node)", reason_kinds=("exe_dir",))
        call = self._logged(ev).call_args
        assert call.args[0] == EventType.PROC_SUSPICIOUS
        assert call.kwargs["level"] == LogLevel.WARNING
        assert call.kwargs["file_path"] == "/tmp/b/node"
        assert call.kwargs["proc_pid"] == 9 and call.kwargs["ppid"] == 3
        assert call.kwargs["username"] == "root"
        assert call.kwargs["cmdline"] == "node --token ***"
        assert call.args[1].endswith("| cmd: node --token ***")

    def test_miner_logged_critical(self) -> None:
        ev = ProcessEvent(kind=ProcEventKind.SUSPICIOUS, pid=9, name="x", reason="minerador",
                          reason_kinds=("miner",))
        assert self._logged(ev).call_args.kwargs["level"] == LogLevel.CRITICAL


# ----------------------------------------------------------------------
# Agregação por executável
# ----------------------------------------------------------------------

class TestAggregation:
    def test_same_file_many_pids_one_alert(self, pw: ProcWatcher) -> None:
        with _same_file():
            evs = [_check(pw, _mock_proc("node", "/tmp/b/node"), pid) for pid in range(100, 110)]
        assert [e is not None for e in evs] == [True] + [False] * 9

    def test_count_goes_into_next_alert_after_window(self, pw: ProcWatcher) -> None:
        t = [1000.0]
        with _same_file(), patch.object(pwmod.time, "monotonic", lambda: t[0]):
            assert _check(pw, _mock_proc("node", "/tmp/b/node"), 1) is not None
            for pid in (2, 3, 4):
                assert _check(pw, _mock_proc("node", "/tmp/b/node"), pid) is None
            t[0] += pwmod._EXE_AGGREGATE_WINDOW + 1
            ev = _check(pw, _mock_proc("node", "/tmp/b/node"), 5)
        assert ev is not None and ev.aggregated == 3
        assert "[+3 processo(s)" in format_proc_suspicious(ev)

    def test_replaced_file_alerts_again(self, pw: ProcWatcher) -> None:
        with _same_file(("/tmp/b/node", 1, 2, 3)):
            assert _check(pw, _mock_proc("node", "/tmp/b/node"), 1) is not None
        with _same_file(("/tmp/b/node", 1, 2, 999)):          # mtime mudou
            assert _check(pw, _mock_proc("node", "/tmp/b/node"), 2) is not None

    def test_new_reason_kind_alerts(self, pw: ProcWatcher) -> None:
        with _same_file():
            assert _check(pw, _mock_proc("node", "/tmp/b/node"), 1) is not None
            busy = _mock_proc("node", "/tmp/b/node", cpu=99.0)
            assert _check(pw, busy, 2) is None                 # 1º ciclo de CPU: só exe_dir
            ev = _check(pw, busy, 2)
            assert ev is not None and "cpu" in ev.reason_kinds
            other = _mock_proc("node", "/tmp/b/node", cpu=99.0)
            assert _check(pw, other, 3) is None
            assert _check(pw, other, 3) is None                # exe_dir+cpu já alertado

    def test_miner_never_aggregated(self, pw: ProcWatcher) -> None:
        cmd = ["node", "-o", "stratum+tcp://pool.x:3333", "-u", "4AbCdEf", "--donate-level=1"]
        with _same_file():
            evs = [_check(pw, _mock_proc("node", "/tmp/b/node", cmd), pid) for pid in (1, 2, 3)]
        assert all(e is not None for e in evs)

    def test_memfd_never_aggregated(self, pw: ProcWatcher) -> None:
        with _same_file(("/memfd:x", 1, 2, 3)):
            evs = [_check(pw, _mock_proc("x", "/memfd:x (deleted)"), pid) for pid in (1, 2)]
        assert all(e is not None for e in evs)

    def test_no_identity_no_aggregation(self, pw: ProcWatcher) -> None:
        with patch.object(ProcWatcher, "_exe_identity", staticmethod(lambda pid, exe: None)):
            evs = [_check(pw, _mock_proc("node", "/tmp/b/node"), pid) for pid in (1, 2)]
        assert all(e is not None for e in evs)

    def test_memory_bounded(self, pw: ProcWatcher) -> None:
        with patch.object(ProcWatcher, "_exe_identity",
                          staticmethod(lambda pid, exe: (exe, 0, pid, 0))):
            for pid in range(pwmod._EXE_AGGREGATE_MAX + 50):
                _check(pw, _mock_proc("x", f"/tmp/x{pid}"), pid)
        assert len(pw._exe_alerted) <= pwmod._EXE_AGGREGATE_MAX


# ----------------------------------------------------------------------
# Kernel de verdade: processos reais do mesmo binário copiado
# ----------------------------------------------------------------------

class TestRealProcesses:
    def _spawn(self, exe: str, n: int) -> list[subprocess.Popen]:
        return [subprocess.Popen([exe, "30"]) for _ in range(n)]

    def test_real_copies(self, tmp_path, pw: ProcWatcher) -> None:
        sleep = shutil.which("sleep")
        if not sleep:
            pytest.skip("sem sleep")
        exe = tmp_path / "node"
        shutil.copy2(sleep, exe)
        os.chmod(exe, 0o755)
        root = str(tmp_path)
        procs = self._spawn(str(exe), 3)
        try:
            time.sleep(0.3)
            with patch.object(pwmod, "_SUSPICIOUS_EXEC_DIRS", {root}):
                evs = [asyncio.run(pw._check_suspicious(p.pid)) for p in procs]
                assert [e is not None for e in evs] == [True, False, False]
                assert f"({exe})" in evs[0].reason
                assert evs[0].ppid == os.getpid()

                # Outro arquivo no mesmo caminho (inode novo) = alerta novo.
                os.unlink(exe)
                shutil.copy2(sleep, exe)
                os.chmod(exe, 0o755)
                fresh = self._spawn(str(exe), 1)
                procs += fresh
                time.sleep(0.3)
                ev = asyncio.run(pw._check_suspicious(fresh[0].pid))
                assert ev is not None
        finally:
            for p in procs:
                p.kill()
                p.wait()


# ----------------------------------------------------------------------
# SQLite real, lido com a mesma query da ponte do Council
# ----------------------------------------------------------------------

class TestSQLiteAsBridgeReadsIt:
    def test_row(self, tmp_path) -> None:
        import sqlite3
        from ekprotection.config.manager import ConfigManager
        from ekprotection.logs.manager import LogManager
        from ekprotection.monitor.manager import MonitorManager

        cfg = ConfigManager(tmp_path / "config.yaml")
        cfg.load()
        cfg.set("logs.db_path", str(tmp_path / "ekp.db"))
        cfg.set("logs.dir", str(tmp_path / "logs"))
        cfg.set("logs.structured", True)
        log = LogManager(cfg)
        log.open()
        try:
            mgr = MonitorManager.__new__(MonitorManager)
            mgr._log = log
            for kinds, reason in ((("exe_dir",), "executável em /tmp (/tmp/b/node)"),
                                  (("miner",), "minerador na cmdline (stratum)")):
                mgr._log_event_from(ProcessEvent(
                    kind=ProcEventKind.SUSPICIOUS, pid=9, name="node", exe="/tmp/b/node",
                    cmdline=["node", "--pass=x1"], ppid=3, username="root",
                    reason=reason, reason_kinds=kinds))
        finally:
            log.close()
        con = sqlite3.connect(tmp_path / "ekp.db")
        rows = con.execute("select level,event_type,message,file_path from log_entries "
                           "where level in ('WARNING','CRITICAL','ERROR') order by id").fetchall()
        assert [(r[0], r[1], r[3]) for r in rows] == [
            ("WARNING", "process.suspicious", "/tmp/b/node"),
            ("CRITICAL", "process.suspicious", "/tmp/b/node"),
        ]
        assert all("x1" not in r[2] and "usuário root" in r[2] for r in rows)
