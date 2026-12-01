"""
tests/test_ipc_privilege.py
===========================
O socket é 0660 root:ek-protection, para quem está no grupo consultar o
daemon sem sudo. O daemon não conferia quem pedia: um membro do grupo (ou
qualquer programa rodando como ele) mandava ``stop`` e o antivírus saía
limpo, sem senha, e o systemd (``Restart=on-failure``) não religava
(ERP #25, 2026-11-30).

``_peer_uid`` é trocado nos testes de recusa porque a suíte roda com um
usuário só; ``test_peer_uid_comes_from_kernel`` cobre a leitura real
(SO_PEERCRED) num socket de verdade.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, AsyncIterator, Callable
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from typer.testing import CliRunner

import ekprotection.daemon as daemon
from ekprotection.config.manager import ConfigManager
from ekprotection.daemon import IPCClient, IPCServer
from ekprotection.scanner.engine import ScanEngine

OTHER_UID = os.geteuid() + 4000   # nem root nem o dono do daemon


def _scanner(cfg: ConfigManager, quar: MagicMock) -> ScanEngine:
    sig = MagicMock()
    sig.lookup.return_value = {
        "name": "Teste.Critico", "threat_type": "Teste",
        "severity": "crítico", "source": "teste",
    }
    return ScanEngine(cfg, sig_db=sig, quar_manager=quar)


@pytest.fixture
def world(tmp_path: Path) -> dict[str, Any]:
    cfg = ConfigManager(str(tmp_path / "config.yaml"))
    cfg.load()
    cfg.set("quarantine.auto_quarantine_critical", True)
    quar = MagicMock()
    scanner = _scanner(cfg, quar)
    updater = MagicMock()
    updater.update_now.return_value = None
    engine = MagicMock()
    engine.status.return_value = {"state": "RUNNING"}
    engine.reload.return_value = {"applied": True}
    engine.get_subsystem.side_effect = {"scanner": scanner, "updater": updater}.get
    watch = tmp_path / "alvos"
    watch.mkdir()
    (watch / "alvo.bin").write_bytes(b"amostra inofensiva\n")
    return {
        "engine": engine, "quar": quar, "updater": updater, "watch": watch,
        "target": str(watch / "alvo.bin"), "sock": str(tmp_path / "s.sock"),
    }


@pytest_asyncio.fixture
async def server(world: dict) -> AsyncIterator[IPCServer]:
    world["engine"]._stop_event = asyncio.Event()
    srv = IPCServer(world["sock"], world["engine"])
    await srv.start()
    try:
        yield srv
    finally:
        await srv.stop()


async def _call(fn: Callable[[], Any]) -> Any:
    return await asyncio.get_running_loop().run_in_executor(None, fn)


def _as_uid(monkeypatch: pytest.MonkeyPatch, uid: int | None) -> None:
    monkeypatch.setattr(daemon, "_peer_uid", lambda _writer: uid, raising=False)


class TestControlCommands:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("uid", [OTHER_UID, None])
    @pytest.mark.parametrize("cmd", ["stop", "reload", "update"])
    async def test_refused_without_privilege(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch,
        cmd: str, uid: int | None,
    ) -> None:
        _as_uid(monkeypatch, uid)
        resp = await _call(lambda: IPCClient(world["sock"]).send(cmd))
        await asyncio.sleep(0.3)   # o stop age 0,1 s depois da resposta

        assert resp["ok"] is False
        assert "root" in resp["error"]
        assert not world["engine"]._stop_event.is_set()
        world["engine"].reload.assert_not_called()
        world["updater"].update_now.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("uid", [0, os.geteuid()])
    async def test_root_and_owner_can_stop(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch, uid: int,
    ) -> None:
        _as_uid(monkeypatch, uid)
        resp = await _call(lambda: IPCClient(world["sock"]).send("stop"))
        await asyncio.sleep(0.3)
        assert resp["ok"] is True
        assert world["engine"]._stop_event.is_set()

    @pytest.mark.asyncio
    async def test_read_commands_stay_open(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _as_uid(monkeypatch, OTHER_UID)
        client = IPCClient(world["sock"])
        assert (await _call(lambda: client.send("ping")))["data"] == "pong"
        assert (await _call(lambda: client.send("status")))["ok"] is True

    def test_dispatch_without_identity_is_refused(self, world: dict) -> None:
        srv = IPCServer(world["sock"], world["engine"])
        resp = json.loads(asyncio.run(srv._dispatch({"cmd": "stop"})))
        assert resp["ok"] is False

    @pytest.mark.asyncio
    async def test_peer_uid_comes_from_kernel(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seen: list[int | None] = []
        real = daemon._peer_uid

        def spy(writer: Any) -> int | None:
            seen.append(real(writer))
            return seen[-1]

        monkeypatch.setattr(daemon, "_peer_uid", spy)
        await _call(lambda: IPCClient(world["sock"]).send("ping"))
        assert seen == [os.getuid()]


class TestScanNeverQuarantinesForOthers:
    """Quarentena remove arquivo como root: só a pedido de quem é root."""

    async def _run(self, world: dict, cmd: str) -> dict:
        client = IPCClient(world["sock"])
        if cmd == "scan_file":
            resp = await _call(lambda: client.send("scan_file", path=world["target"]))
            return resp["data"]
        data = await _call(
            lambda: client.send_stream("scan_paths", paths=[str(world["watch"])])
        )
        return data["results"][0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cmd", ["scan_file", "scan_paths"])
    async def test_other_user_only_gets_the_report(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch, cmd: str,
    ) -> None:
        _as_uid(monkeypatch, OTHER_UID)
        result = await self._run(world, cmd)
        assert result["risk_level"] == "crítico"
        world["quar"].quarantine_file.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cmd", ["scan_file", "scan_paths"])
    async def test_privileged_scan_still_quarantines(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch, cmd: str,
    ) -> None:
        _as_uid(monkeypatch, 0)
        await self._run(world, cmd)
        world["quar"].quarantine_file.assert_called_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cmd,method", [
        ("scan_quick", "scan_quick"), ("scan_full", "scan_full"),
    ])
    async def test_quick_and_full_follow_the_same_rule(
        self, world: dict, server: IPCServer, monkeypatch: pytest.MonkeyPatch,
        cmd: str, method: str,
    ) -> None:
        cfg = world["engine"].get_subsystem("scanner").config
        cfg.set("scanner.quick_scan_paths", [str(world["watch"])])
        cfg.set("monitor.paths", [str(world["watch"])])
        _as_uid(monkeypatch, OTHER_UID)
        data = await _call(lambda: IPCClient(world["sock"]).send_stream(cmd))
        assert data["scanned_files"] == 1
        world["quar"].quarantine_file.assert_not_called()


class TestCliStop:
    def test_refusal_is_not_reported_as_success(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from ekprotection.cli.app import app

        monkeypatch.setattr(IPCClient, "is_alive", lambda self: True)
        monkeypatch.setattr(
            IPCClient, "send",
            lambda self, cmd, **kw: {"ok": False, "error": "Comando 'stop' exige root."},
        )
        done = CliRunner().invoke(app, ["stop", "--config", str(tmp_path / "c.yaml")])
        assert done.exit_code == 1
        assert "Sinal de parada enviado" not in done.output
