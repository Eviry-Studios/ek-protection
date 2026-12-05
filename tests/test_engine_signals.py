"""
SIGTERM/SIGHUP não podem se perder quando o self-pipe do loop está cheio.

Achado 2026-12-04 (restart da VPS, sessão local): o daemon ignorou o SIGTERM
("Exception ignored when trying to write to the signal wakeup fd ...
BlockingIOError: [Errno 11]") e o systemd o matou com SIGKILL depois de 30 s.

Causa: com loop.add_signal_handler o asyncio só fica sabendo do sinal pelo
byte que o C escreve no self-pipe do loop. Esse pipe é o mesmo que recebe 1
byte por call_soon_threadsafe (o fs_watcher chama 1 por evento). Sob
enxurrada, com o loop atrasado, o pipe enche, o byte do sinal é descartado e
o sinal some. Aqui o pipe é enchido de propósito, de forma determinística.
"""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ekprotection.config.manager import ConfigManager
from ekprotection.core.engine import EKEngine, EngineState


_INITS = ("_init_logs", "_init_auth", "_init_exceptions", "_init_monitor",
          "_init_quarantine", "_init_heuristics", "_init_scanner",
          "_init_updater")


def _fill_self_pipe(loop: asyncio.AbstractEventLoop) -> int:
    """Enche o self-pipe do loop como uma enxurrada de call_soon_threadsafe
    com o loop ocupado. Devolve quantos bytes couberam."""
    csock = loop._csock  # type: ignore[attr-defined]
    n = 0
    try:
        while True:
            csock.send(b"\0")
            n += 1
            if n > 10_000_000:  # nunca deveria chegar aqui
                break
    except BlockingIOError:
        pass
    return n


async def _started_engine(tmp_path: Path) -> EKEngine:
    cp = tmp_path / "config.yaml"
    cp.write_text("monitor:\n  paths: []\n")
    os.chmod(cp, 0o600)
    eng = EKEngine(ConfigManager(cp).load())
    patches = [patch.object(EKEngine, name, AsyncMock()) for name in _INITS]
    for p in patches:
        p.start()
    try:
        await eng.start()
    finally:
        for p in patches:
            p.stop()
    return eng


@pytest.fixture
def restore_signals():
    saved = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    yield
    for s, h in saved.items():
        signal.signal(s, h)


class TestSignalWithFullSelfPipe:

    async def test_sigterm_not_lost_when_self_pipe_full(self, tmp_path, restore_signals) -> None:
        eng = await _started_engine(tmp_path)
        try:
            n = _fill_self_pipe(asyncio.get_running_loop())
            assert n > 0
            os.kill(os.getpid(), signal.SIGTERM)
            await asyncio.wait_for(eng.wait(), timeout=5.0)
        finally:
            await eng.stop()
        assert eng.state == EngineState.STOPPED

    async def test_sighup_not_lost_when_self_pipe_full(self, tmp_path, restore_signals) -> None:
        eng = await _started_engine(tmp_path)
        try:
            eng.reload = MagicMock(return_value={})  # type: ignore[method-assign]
            _fill_self_pipe(asyncio.get_running_loop())
            os.kill(os.getpid(), signal.SIGHUP)
            deadline = time.monotonic() + 5.0
            while not eng.reload.called and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert eng.reload.call_count == 1
            # Reload não é parada.
            assert not eng._stop_event.is_set()  # type: ignore[union-attr]
        finally:
            await eng.stop()

    async def test_sigterm_with_empty_pipe_still_works(self, tmp_path, restore_signals) -> None:
        eng = await _started_engine(tmp_path)
        try:
            os.kill(os.getpid(), signal.SIGTERM)
            await asyncio.wait_for(eng.wait(), timeout=5.0)
        finally:
            await eng.stop()

    async def test_repeated_sigterm_is_harmless(self, tmp_path, restore_signals) -> None:
        eng = await _started_engine(tmp_path)
        try:
            _fill_self_pipe(asyncio.get_running_loop())
            for _ in range(5):
                os.kill(os.getpid(), signal.SIGTERM)
            await asyncio.wait_for(eng.wait(), timeout=5.0)
        finally:
            await eng.stop()
        assert eng.state == EngineState.STOPPED


class TestSignalHandlerLifecycle:

    async def test_stop_restores_previous_handlers(self, tmp_path, restore_signals) -> None:
        calls: list[int] = []
        mine = lambda signum, frame: calls.append(signum)  # noqa: E731
        signal.signal(signal.SIGTERM, mine)
        eng = await _started_engine(tmp_path)
        assert signal.getsignal(signal.SIGTERM) is not mine
        await eng.stop()
        assert signal.getsignal(signal.SIGTERM) is mine
        assert eng._prev_signal_handlers == {}

    async def test_stop_does_not_clobber_handler_set_by_someone_else(
            self, tmp_path, restore_signals) -> None:
        eng = await _started_engine(tmp_path)
        other = lambda signum, frame: None  # noqa: E731
        signal.signal(signal.SIGHUP, other)
        await eng.stop()
        assert signal.getsignal(signal.SIGHUP) is other

    def test_signal_after_loop_closed_goes_to_previous_handler(self, restore_signals) -> None:
        """Se o motor não parou direito e o loop fechou, um SIGTERM não pode
        ser engolido: vai para o handler anterior."""
        calls: list[int] = []
        signal.signal(signal.SIGTERM, lambda signum, frame: calls.append(signum))
        eng = EKEngine(MagicMock())
        loop = asyncio.new_event_loop()
        try:
            eng._install_signal_handlers(loop)
        finally:
            loop.close()
        os.kill(os.getpid(), signal.SIGTERM)
        deadline = time.monotonic() + 2.0
        while not calls and time.monotonic() < deadline:
            time.sleep(0.01)
        assert calls == [signal.SIGTERM]

    def test_signal_after_loop_closed_with_ignored_previous(self, restore_signals) -> None:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        eng = EKEngine(MagicMock())
        loop = asyncio.new_event_loop()
        try:
            eng._install_signal_handlers(loop)
        finally:
            loop.close()
        os.kill(os.getpid(), signal.SIGHUP)  # não pode matar o pytest
        time.sleep(0.05)
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN


# ---------------------------------------------------------------------------
# Ponta a ponta: daemon real em subprocesso, pipe cheio logo após o READY
# ---------------------------------------------------------------------------

_DRIVER = textwrap.dedent("""
    import asyncio, os, signal, sys
    import ekprotection.daemon as d

    _orig = d._notify_systemd
    def _notify(msg):
        _orig(msg)
        if "READY=1" in msg:
            loop = asyncio.get_running_loop()
            csock = loop._csock
            n = 0
            try:
                while True:
                    csock.send(b"\\0"); n += 1
            except BlockingIOError:
                pass
            print(f"PIPE_CHEIO {n}", flush=True)
            os.kill(os.getpid(), signal.SIGTERM)
    d._notify_systemd = _notify
    d.run_daemon(sys.argv[1])
""")


def test_real_daemon_exits_on_sigterm_with_full_self_pipe(tmp_path: Path) -> None:
    watch = tmp_path / "watch"
    watch.mkdir()
    cfg = tmp_path / "config.yaml"
    cfg.write_text(f"monitor:\n  paths:\n    - {watch}\nsignatures:\n  auto_update: false\n")
    os.chmod(cfg, 0o600)
    driver = tmp_path / "driver.py"
    driver.write_text(_DRIVER)
    env = dict(os.environ, EKP_DATA_DIR=str(tmp_path))
    proc = subprocess.Popen([sys.executable, str(driver), str(cfg)], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        pytest.fail(f"daemon ignorou o SIGTERM com o self-pipe cheio:\n{out[-3000:]}")
    assert "PIPE_CHEIO" in out, out[-3000:]
    assert proc.returncode == 0, out[-3000:]
    assert "Sinal de parada recebido" in out
    assert "Daemon encerrado" in out
    assert "signal wakeup fd" not in out
    assert not (tmp_path / "run" / "daemon.pid").exists()
