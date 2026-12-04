"""
Rodada 2026-12-04 (ERP #25): processo disfarçado de thread do kernel.

Nenhum alerta saía para processo comum com comm `kworker/0:1` (prctl) ou
argv[0] `[kworker/u8:2]`. No sentido oposto, kworker real com CPU alta
virava "processo suspeito" na VPS (2 alertas em 01–03/12).
Os processos reais daqui são `sleep`, inofensivos.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch

import psutil
import pytest

from ekprotection.logs.models import LogLevel
from ekprotection.monitor.manager import proc_suspicious_level
from ekprotection.monitor.proc_watcher import (
    _MAPS_RESCAN_TICKS,
    ProcWatcher,
    _looks_like_kthread,
)

CHILD = (
    "import ctypes,sys,time\n"
    "ctypes.CDLL(None).prctl(15, sys.argv[1].encode(), 0, 0, 0)\n"
    "print('ok', flush=True)\n"
    "time.sleep(60)\n"
)


def _mock(name, exe, cmdline=None, cpu=0.0):
    m = MagicMock(spec=psutil.Process)
    m.name.return_value = name
    m.exe.return_value = exe
    m.cmdline.return_value = [name] if cmdline is None else cmdline
    m.create_time.return_value = 1.0
    m.cpu_percent.return_value = cpu
    m.net_connections.return_value = []
    m.ppid.return_value = 2
    m.username.return_value = "root"
    m.memory_percent.return_value = 0.0
    return m


def _check(pw, proc, pid=4_000_000, kthread=False):
    with patch("psutil.Process", return_value=proc), \
         patch.object(ProcWatcher, "_is_kernel_thread", staticmethod(lambda p: kthread)):
        return asyncio.run(pw._check_suspicious(pid))


@pytest.fixture
def pw():
    return ProcWatcher(asyncio.Queue(), interval=1.0)


@pytest.mark.parametrize("name", [
    "kworker/0:1", "kworker/u8:2", "kworker/0:1H", "kworker/u16:3-events_unbound",
    "kworker/2:1+events_freezable", "kworker/R-rcu_g", "kworker", "ksoftirqd/0",
    "migration/3", "kthreadd", "kswapd0", "rcu_sched", "jbd2/sda1-8", "irq/24-pciehp",
])
def test_kernel_names(name):
    assert _looks_like_kthread(name, "") == name
    assert _looks_like_kthread("x", f"[{name}]") == f"[{name}]"


@pytest.mark.parametrize("name, argv0", [
    ("migration", "migration"), ("watchdog", "/usr/sbin/watchdog"), ("irqbalance", "irqbalance"),
    ("python", "[celeryd: w1@host:MainProcess]"), ("x", "[migration]"), ("test", "["),
    ("x", "[]"), ("x", ""), ("kworker-app", "kworker-app"), ("sd-pam", "(sd-pam)"),
    ("node", "kworker/0:1"), ("jbd2-tool", "x"), ("x", "[kworker/0:1" + "a" * 100 + "]"),
])
def test_legit_names(name, argv0):
    assert _looks_like_kthread(name, argv0) is None


def test_real_kthread_high_cpu_is_silent(pw):
    proc = _mock("kworker/2:1+events_freezable", "", [], cpu=100.0)
    for _ in range(4):
        assert _check(pw, proc, kthread=True) is None


def test_no_exe_and_not_kthread_keeps_cpu_alert(pw):
    proc = _mock("foo", "", [], cpu=100.0)
    _check(pw, proc)
    ev = _check(pw, proc)
    assert ev is not None and ev.reason_kinds == ("cpu",)


def test_usermodehelper_before_exec_is_silent(pw):
    assert _check(pw, _mock("kworker/u8:1", "", [])) is None


def test_masquerade_is_critical_and_not_aggregated(pw):
    with patch.object(ProcWatcher, "_exe_identity", staticmethod(lambda pid, exe: ("k", 1, 2, 3))):
        for pid in (4_000_001, 4_000_002):
            ev = _check(pw, _mock("kworker/0:1", "/usr/bin/foo"), pid)
            assert ev is not None and ev.reason_kinds == ("kthread",)
            assert "/usr/bin/foo" in ev.reason
            assert proc_suspicious_level(ev) == LogLevel.CRITICAL


def test_trusted_name_does_not_hide_it(pw):
    # `kthreadd` está na lista de confiáveis e o exe é de diretório de sistema.
    ev = _check(pw, _mock("kthreadd", "/usr/bin/foo"))
    assert ev is not None and "kthread" in ev.reason_kinds


def test_mapped_library_still_reported(pw):
    maps = "7f00-7f10 r-xp 0 08:01 9 /tmp/x.so\n"
    with patch.object(ProcWatcher, "_read_maps", staticmethod(lambda pid: maps)):
        ev = _check(pw, _mock("kworker/0:1", "/usr/bin/foo"))
    assert ev.reason_kinds == ("kthread", "mapped")


def test_argv_rewritten_later_is_seen(pw):
    proc = _mock("foo", "/usr/bin/foo")
    assert _check(pw, proc) is None
    proc.cmdline.return_value = ["[kworker/u8:2]"]
    pw._tick_no += _MAPS_RESCAN_TICKS
    ev = _check(pw, proc)
    assert ev is not None and "kthread" in ev.reason_kinds


@pytest.mark.parametrize("flags, expected", [(0x00200040, True), (0x00400040, False)])
def test_stat_parsing_with_hostile_comm(flags, expected):
    data = f"9 (a) R 1 (x) S 2 0 0 0 -1 {flags} 0 0".encode()
    m = MagicMock()
    m.__enter__.return_value.read.return_value = data
    with patch("builtins.open", return_value=m):
        assert ProcWatcher._is_kernel_thread(9) is expected


def test_stat_unreadable_is_not_kthread():
    assert ProcWatcher._is_kernel_thread(2**30) is False


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux")
class TestRealProcess:
    @pytest.mark.parametrize("comm", ["kworker/0:1", "kthreadd"])
    def test_prctl_comm(self, pw, comm):
        p = subprocess.Popen([sys.executable, "-c", CHILD, comm], stdout=subprocess.PIPE)
        try:
            p.stdout.readline()
            ev = asyncio.run(pw._check_suspicious(p.pid))
            assert ev is not None and "kthread" in ev.reason_kinds
        finally:
            p.kill()
            p.wait()
            p.stdout.close()

    @pytest.mark.parametrize("argv0, hit", [("[kworker/u8:2]", True), ("sleep", False)])
    def test_argv0(self, pw, argv0, hit):
        p = subprocess.Popen([argv0, "60"], executable="/bin/sleep")
        try:
            for _ in range(100):
                if psutil.Process(p.pid).cmdline()[:1] == [argv0]:
                    break
                time.sleep(0.02)
            ev = asyncio.run(pw._check_suspicious(p.pid))
            kinds = ev.reason_kinds if ev else ()
            assert ("kthread" in kinds) is hit
        finally:
            p.kill()
            p.wait()

    def test_real_kthreadd(self):
        try:
            name = psutil.Process(2).name()
        except psutil.Error:
            pytest.skip("sem PID 2 (container)")
        if name != "kthreadd":
            pytest.skip("PID 2 não é kthreadd")
        assert ProcWatcher._is_kernel_thread(2) is True
