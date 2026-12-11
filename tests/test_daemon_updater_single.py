"""
O daemon usa UM UpdateManager só, e o engine.stop() encerra o loop dele.

Achado 2026-12-07 (rotina 03:00, ERP #25; anotado em aberto na rodada de
04/12): o motor criava um UpdateManager em _init_updater() e o _daemon_loop
criava OUTRO e o registrava por cima no mesmo nome. Efeitos:

- `ekp status` (engine.status) lia a 1ª instância: "running: False" e
  "last_check: nunca" para sempre, mesmo com o loop rodando e depois de um
  `ekp update` pelo daemon (que ia para a 2ª instância);
- engine.stop() chamava stop() na instância errada e a task do loop
  (`ekp-updater`) não estava em engine._tasks: ficava viva depois do stop,
  com logs/quarentena já fechados, até o asyncio.run cancelar tudo no fim;
- o loop automático e o `ekp update` podiam baixar/gravar assinaturas ao
  mesmo tempo (instâncias diferentes, nenhuma trava).
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ekprotection import daemon
from ekprotection.config.manager import ConfigManager
from ekprotection.core.engine import EKEngine
from ekprotection.updater.manager import UpdateManager


def _fake_result():
    r = MagicMock()
    r.updated = False
    r.version_before = r.version_after = "1.0.0"
    r.added = 0
    return r


async def _run_daemon_until_ready(tmp_path: Path, monkeypatch, auto_update: bool = True):
    cp = tmp_path / "config.yaml"
    cp.write_text(
        "monitor:\n  paths: []\n"
        f"signatures:\n  auto_update: {'true' if auto_update else 'false'}\n"
        "  update_interval_hours: 24\n"
    )
    os.chmod(cp, 0o600)
    monkeypatch.setenv("EKP_DATA_DIR", str(tmp_path))
    fetches: list[float] = []

    def fake_update(self):
        fetches.append(time.monotonic())
        return _fake_result()

    # Nada de rede: o fetcher real nunca é chamado.
    monkeypatch.setattr("ekprotection.updater.fetcher.SignatureFetcher.update", fake_update)

    engines: list[EKEngine] = []

    class RecEngine(EKEngine):
        def __init__(self, cfg):
            super().__init__(cfg)
            engines.append(self)

    ready = asyncio.Event()

    def notify(msg: str) -> None:
        if msg.startswith("READY=1"):
            ready.set()

    monkeypatch.setattr(daemon, "EKEngine", RecEngine)
    monkeypatch.setattr(daemon, "_notify_systemd", notify)
    cfg = ConfigManager(cp).load()
    task = asyncio.create_task(daemon._daemon_loop(cfg))
    await asyncio.wait_for(ready.wait(), 30)
    for _ in range(50):          # deixa o loop do updater dar o 1º passo
        await asyncio.sleep(0.01)
        if fetches:
            break
    return engines[0], task, fetches


def _updater_tasks():
    return [t for t in asyncio.all_tasks() if t.get_name() == "ekp-updater"]


@pytest.mark.asyncio
async def test_single_updater_instance(tmp_path, monkeypatch):
    eng, task, _ = await _run_daemon_until_ready(tmp_path, monkeypatch)
    try:
        assert eng.updater is not None
        assert eng.get_subsystem("updater") is eng.updater
    finally:
        await eng.stop()
        await asyncio.wait_for(task, 30)


@pytest.mark.asyncio
async def test_status_reports_running_loop(tmp_path, monkeypatch):
    eng, task, fetches = await _run_daemon_until_ready(tmp_path, monkeypatch)
    try:
        assert fetches, "loop automático não rodou a 1ª verificação"
        st = eng.status()["updater"]
        assert st["running"] is True
        assert st["last_check"] != "nunca"
    finally:
        await eng.stop()
        await asyncio.wait_for(task, 30)


@pytest.mark.asyncio
async def test_status_reflects_update_via_daemon(tmp_path, monkeypatch):
    # auto_update off (como na VPS): só o `ekp update` pelo IPC atualiza.
    eng, task, _ = await _run_daemon_until_ready(tmp_path, monkeypatch, auto_update=False)
    try:
        assert eng.status()["updater"]["last_check"] == "nunca"
        # mesmo caminho do IPC _cmd_update
        eng.get_subsystem("updater").update_now(False)
        assert eng.status()["updater"]["last_check"] != "nunca"
    finally:
        await eng.stop()
        await asyncio.wait_for(task, 30)


@pytest.mark.asyncio
async def test_engine_stop_ends_updater_loop(tmp_path, monkeypatch):
    eng, task, _ = await _run_daemon_until_ready(tmp_path, monkeypatch)
    assert [t for t in _updater_tasks() if not t.done()], "loop não iniciou"
    await eng.stop()
    # Logo depois do stop (antes do asyncio.run limpar), o loop já acabou.
    assert not [t for t in _updater_tasks() if not t.done()]
    assert eng.updater.status()["running"] is False
    await asyncio.wait_for(task, 30)


@pytest.mark.asyncio
async def test_no_loop_task_when_auto_update_off(tmp_path, monkeypatch):
    eng, task, fetches = await _run_daemon_until_ready(tmp_path, monkeypatch, auto_update=False)
    try:
        assert not fetches
        assert not [t for t in _updater_tasks() if not t.done()]
    finally:
        await eng.stop()
        await asyncio.wait_for(task, 30)


def test_concurrent_updates_are_serialized(tmp_path, monkeypatch):
    """Loop automático (executor) e `ekp update` (IPC) na mesma instância
    não baixam/gravam assinaturas ao mesmo tempo."""
    monkeypatch.setenv("EKP_DATA_DIR", str(tmp_path))
    cfg = MagicMock()
    cfg.get.side_effect = lambda k, d=None: d
    mgr = UpdateManager(cfg, sig_db=MagicMock())
    mgr.initialize()

    active = 0
    peak = 0
    lock = threading.Lock()

    def slow_update():
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.2)
        with lock:
            active -= 1
        return _fake_result()

    mgr._fetcher.update = slow_update  # type: ignore[union-attr]

    async def both():
        loop = asyncio.get_running_loop()
        await asyncio.gather(
            mgr._check_and_update(),
            loop.run_in_executor(None, mgr.update_now, False),
        )

    asyncio.run(both())
    assert peak == 1
