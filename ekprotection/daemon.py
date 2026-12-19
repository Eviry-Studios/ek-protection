"""
ekprotection.daemon
====================
Daemon do EK-Protection com Unix socket IPC.

Funcionalidades (Patch 9):
  - Unix socket IPC para comunicação CLI ↔ daemon em tempo real
  - Protocolo JSON newline-delimited sobre socket
  - Comandos suportados: status, stop, scan_file, update
  - PID file para controle de instância única
  - Suporte a systemd notify (sd_notify) se disponível
  - Loop assíncrono completo com todos os subsistemas
  - Shutdown limpo via SIGTERM/SIGINT

Protocolo IPC (linha por mensagem):
  Request:  {"cmd": "status"}\n
  Response: {"ok": true, "data": {...}}\n

  Request:  {"cmd": "scan_file", "path": "/tmp/x.sh"}\n
  Response: {"ok": true, "data": {"verdict": "clean", ...}}\n

  Request:  {"cmd": "stop"}\n
  Response: {"ok": true, "data": "stopping"}\n

Protocolo de streaming (Patch 11) — scan_quick/scan_full/scan_paths:
  A conexão recebe várias linhas JSON em vez de uma resposta só, pra dar
  progresso em tempo real de scans longos:
  Request:  {"cmd": "scan_full"}\n
  Response: {"ok": true, "event": "progress", "data": {"path": "/tmp/x"}}\n
            {"ok": true, "event": "progress", "data": {"path": "/tmp/y"}}\n
            ... (1 por arquivo escaneado)
            {"ok": true, "event": "result", "data": {...summary(), "results": [...]}}\n
  Erro no meio do scan: {"ok": false, "error": "..."}\n (última linha, sem
  "result" depois).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import socket
import struct
import sys
from functools import partial
from pathlib import Path
from typing  import Any, Callable, Optional

from ekprotection import __version__
from ekprotection.config.manager import ConfigManager
from ekprotection.core.engine    import EKEngine, EngineState
from ekprotection.textsafe       import safe_obj

logger = logging.getLogger(__name__)

# Tamanho máximo de mensagem IPC (4MB)
_MAX_MSG_SIZE = 4 * 1024 * 1024


# ---------------------------------------------------------------------------
# Protocolo IPC
# ---------------------------------------------------------------------------

def _line(message: dict) -> bytes:
    # safe_obj: um único nome fora de UTF-8 derrubava a resposta inteira
    # (scan completo incluído).
    return (json.dumps(safe_obj(message), ensure_ascii=False) + "\n").encode()


def _ok(data: Any) -> bytes:
    return _line({"ok": True,  "data": data})


def _err(msg: str, **extra: Any) -> bytes:
    return _line({"ok": False, "error": msg, **extra})


def _stream(event: str, data: Any) -> bytes:
    return _line({"ok": True, "event": event, "data": data})


# Comandos de scan longo: streaming de progresso, múltiplas linhas JSON por
# conexão (evento "progress" repetido + 1 evento "result" final), em vez do
# request/response de 1 linha só do resto do protocolo.
_STREAMING_COMMANDS = {"scan_quick", "scan_full", "scan_paths"}

# Comandos que mudam o daemon. O grupo ek-protection abre o socket para
# consultar; controlar o antivírus continua sendo de root.
_CONTROL_COMMANDS = {"stop", "reload", "update"}

# Escanear lê, com as permissões do daemon (root), o caminho que o cliente
# mandar: devolvia a quem está no grupo o nome e o SHA-256 de arquivo que ele
# não pode ler (/root, chave ou .env de outro usuário). Sem root, o `ekp scan`
# escaneia no próprio processo, com as permissões de quem chamou (ERP #25).
_SCAN_COMMANDS = _STREAMING_COMMANDS | {"scan_file"}

_PRIVILEGED_COMMANDS = _CONTROL_COMMANDS | _SCAN_COMMANDS


def _peer_uid(writer: Any) -> Optional[int]:
    """uid de quem está do outro lado do socket, informado pelo kernel."""
    sock = writer.get_extra_info("socket")
    if sock is None or not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        fmt = "iII"   # pid, uid, gid
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                              struct.calcsize(fmt))
        return struct.unpack(fmt, raw)[1]
    except (OSError, struct.error):
        return None


def _is_privileged(uid: Optional[int]) -> bool:
    """Root ou o próprio dono do daemon. Sem identidade, não."""
    return uid is not None and uid in (0, os.geteuid())


# ---------------------------------------------------------------------------
# Servidor IPC
# ---------------------------------------------------------------------------

class IPCServer:
    """
    Servidor Unix socket para comunicação CLI ↔ daemon.

    Cada conexão é um par request/response (protocolo simples sem estado).
    """

    def __init__(
        self,
        socket_path: str,
        engine:      EKEngine,
    ) -> None:
        self._socket_path = socket_path
        self._engine      = engine
        self._server:     Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        sock = Path(self._socket_path)
        sock.parent.mkdir(parents=True, exist_ok=True)
        sock.unlink(missing_ok=True)   # remove socket anterior se existir

        self._server = await asyncio.start_unix_server(
            self._handle_client, path=self._socket_path
        )
        # Permissões do socket: root (dono) + grupo ek-protection podem
        # ler/escrever. Isso permite que usuários no grupo "ek-protection"
        # rodem `ekp status`, `ekp scan file`, etc. SEM precisar de sudo,
        # enquanto root continua controlando start/stop/auth/quarantine
        # (conferido por comando em _dispatch, via SO_PEERCRED).
        try:
            os.chmod(self._socket_path, 0o660)
        except OSError:
            pass

        try:
            import grp
            ekp_group = grp.getgrnam("ek-protection")
            os.chown(self._socket_path, 0, ekp_group.gr_gid)
            logger.debug("Socket pertence ao grupo 'ek-protection' (gid=%d).", ekp_group.gr_gid)
        except (KeyError, PermissionError, OSError):
            # Grupo não existe ainda (ex: rodando fora do install.sh) —
            # o socket fica acessível apenas por root. Não é fatal.
            logger.debug(
                "Grupo 'ek-protection' não encontrado; socket restrito a root. "
                "Crie o grupo com: sudo groupadd ek-protection && "
                "sudo usermod -aG ek-protection <seu_usuario>"
            )

        logger.info("IPC socket aberto: %s", self._socket_path)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        Path(self._socket_path).unlink(missing_ok=True)
        logger.info("IPC socket fechado.")

    # ------------------------------------------------------------------
    # Handler de conexão
    # ------------------------------------------------------------------

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw = await asyncio.wait_for(
                reader.readline(), timeout=10.0
            )
            if not raw:
                return

            try:
                request = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                writer.write(_err("JSON inválido"))
                await writer.drain()
                return

            uid        = _peer_uid(writer)
            privileged = _is_privileged(uid)
            if request.get("cmd", "") in _STREAMING_COMMANDS and privileged:
                await self._dispatch_stream(request, writer, privileged)
            else:
                # Scan recusado é o uso normal do `ekp scan` sem root (cai pro
                # scan local): só tentativa de controle vira WARNING.
                if request.get("cmd", "") in _CONTROL_COMMANDS and not privileged:
                    logger.warning(
                        "Comando '%s' recusado no socket: uid %s não é root.",
                        request.get("cmd"), uid,
                    )
                response = await self._dispatch(request, privileged)
                writer.write(response)
                await writer.drain()

        except asyncio.TimeoutError:
            writer.write(_err("timeout"))
        except Exception as exc:
            logger.debug("Erro IPC: %s", exc)
            try:
                writer.write(_err(str(exc)))
                await writer.drain()
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Dispatcher de comandos
    # ------------------------------------------------------------------

    async def _dispatch(self, req: dict, privileged: bool = False) -> bytes:
        cmd = req.get("cmd", "")

        if cmd in _PRIVILEGED_COMMANDS and not privileged:
            hint = ("sudo systemctl stop ek-protection" if cmd == "stop"
                    else "o mesmo comando com sudo")
            return _err(f"Comando '{cmd}' exige root. Use: {hint}.", needs_root=True)

        if cmd == "status":
            return _ok(self._engine.status())

        if cmd == "ping":
            return _ok("pong")

        if cmd == "stop":
            asyncio.create_task(self._delayed_stop())
            return _ok("stopping")

        if cmd == "reload":
            # Só relê o config do disco (com a mesma recusa de arquivo
            # adulterável do boot), não aceita valor vindo do cliente.
            return _ok(self._engine.reload())

        if cmd == "scan_file":
            return await self._cmd_scan_file(req, privileged)

        if cmd == "update":
            return await self._cmd_update(req)

        if cmd == "quarantine_list":
            return self._cmd_quarantine_list()

        if cmd == "quarantine_info":
            return self._cmd_quarantine_info(req)

        if cmd == "quarantine_stats":
            return self._cmd_quarantine_stats()

        if cmd == "log_tail":
            return self._cmd_log_tail(req)

        if cmd == "log_search":
            return self._cmd_log_search(req)

        if cmd == "exceptions_list":
            return self._cmd_exceptions_list(req)

        return _err(f"Comando desconhecido: {cmd}")

    # ------------------------------------------------------------------
    # Comandos individuais
    # ------------------------------------------------------------------

    async def _cmd_scan_file(self, req: dict, privileged: bool) -> bytes:
        path = req.get("path", "")
        if not path:
            return _err("Campo 'path' obrigatório.")
        scanner = self._engine.get_subsystem("scanner")
        if not scanner:
            return _err("Scanner não disponível.")
        loop   = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None, partial(scanner.scan_file, path, allow_quarantine=privileged)
        )
        return _ok(result.to_dict())

    async def _cmd_update(self, req: dict) -> bytes:
        updater = self._engine.get_subsystem("updater")
        if not updater:
            return _err("Updater não disponível.")
        force  = req.get("force", False)
        loop   = asyncio.get_running_loop()
        result = await loop.run_in_executor(None, updater.update_now, force)
        if result is None:
            return _err("Atualização falhou. Verifique os logs.")
        return _ok({
            "updated":        result.updated,
            "version_before": result.version_before,
            "version_after":  result.version_after,
            "added":          result.added,
            "message":        result.message,
        })

    def _cmd_quarantine_list(self) -> bytes:
        quar = self._engine.quarantine
        if not quar:
            return _err("Quarentena não disponível.")
        entries = quar.list_active()
        return _ok([e.to_dict() for e in entries])

    def _cmd_quarantine_info(self, req: dict) -> bytes:
        quar = self._engine.quarantine
        if not quar:
            return _err("Quarentena não disponível.")
        entry_id = req.get("entry_id")
        if entry_id is None:
            return _err("Campo 'entry_id' obrigatório.")
        entry = quar.get_by_id(entry_id)
        if not entry:
            return _err(f"Item ID {entry_id} não encontrado.")
        return _ok(entry.to_dict())

    def _cmd_quarantine_stats(self) -> bytes:
        quar = self._engine.quarantine
        if not quar:
            return _err("Quarentena não disponível.")
        return _ok(quar.stats())

    def _cmd_log_tail(self, req: dict) -> bytes:
        logs = self._engine.logs
        if not logs:
            return _err("Logs não disponíveis.")
        from ekprotection.logs.models import QueryFilter
        n       = min(req.get("n", 20), 200)
        entries = logs.query(QueryFilter(limit=n, order_desc=True))
        return _ok([e.to_dict() for e in entries])

    def _cmd_log_search(self, req: dict) -> bytes:
        logs = self._engine.logs
        if not logs:
            return _err("Logs não disponíveis.")
        from ekprotection.logs.models import build_query_filter
        try:
            f = build_query_filter(
                query = req.get("query"),
                level = req.get("level"),
                event = req.get("event"),
                since = req.get("since"),
                until = req.get("until"),
                path  = req.get("path"),
                limit = req.get("limit", 50),
            )
        except ValueError as exc:
            return _err(str(exc))

        total   = logs.count(f)
        entries = logs.query(f)
        return _ok({"entries": [e.to_dict() for e in entries], "total": total})

    def _cmd_exceptions_list(self, req: dict) -> bytes:
        exceptions = self._engine.exceptions
        if not exceptions:
            return _err("Exceções não disponíveis.")
        from ekprotection.exceptions.models import ExceptionKind, ExceptionTarget
        try:
            kind   = ExceptionKind(req["kind"])   if req.get("kind")   else None
            target = ExceptionTarget(req["target"]) if req.get("target") else None
        except ValueError as exc:
            return _err(str(exc))
        entries = exceptions.list_all(kind=kind, target=target)
        return _ok([e.to_dict() for e in entries])

    async def _dispatch_stream(
        self, req: dict, writer: asyncio.StreamWriter, privileged: bool = False,
    ) -> None:
        """
        Dispatcher dos comandos de scan longo (scan_quick/scan_full/scan_paths).
        Roda o scan numa thread (ScanEngine já usa ThreadPoolExecutor interno),
        repassando cada progress_cb como evento "progress" pro socket assim que
        chega, e o relatório final como evento "result" ao terminar.
        """
        cmd     = req.get("cmd", "")
        scanner = self._engine.get_subsystem("scanner")
        if not scanner:
            writer.write(_err("Scanner não disponível."))
            await writer.drain()
            return

        loop  = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def progress_cb(fpath: str) -> None:
            loop.call_soon_threadsafe(queue.put_nowait, ("progress", fpath))

        def run_scan() -> None:
            try:
                if cmd == "scan_quick":
                    report = scanner.scan_quick(
                        progress_cb=progress_cb, allow_quarantine=privileged)
                elif cmd == "scan_full":
                    report = scanner.scan_full(
                        progress_cb=progress_cb, allow_quarantine=privileged)
                else:  # scan_paths
                    paths = req.get("paths") or []
                    if not paths:
                        raise ValueError("Campo 'paths' obrigatório para scan_paths.")
                    report = scanner.scan_paths(
                        paths, recursive=True, progress_cb=progress_cb,
                        allow_quarantine=privileged)
                    report.scan_type = "paths"
                loop.call_soon_threadsafe(queue.put_nowait, ("result", report))
            except Exception as exc:
                loop.call_soon_threadsafe(queue.put_nowait, ("error", str(exc)))

        scan_future = loop.run_in_executor(None, run_scan)

        while True:
            kind, payload = await queue.get()
            if kind == "progress":
                writer.write(_stream("progress", {"path": payload}))
                await writer.drain()
                continue
            if kind == "error":
                writer.write(_err(payload))
                await writer.drain()
                break
            # kind == "result"
            data = payload.summary()
            data["results"] = [r.to_dict() for r in payload.results]
            writer.write(_stream("result", data))
            await writer.drain()
            break

        await scan_future

    async def _delayed_stop(self) -> None:
        await asyncio.sleep(0.1)
        if self._engine._stop_event:
            self._engine._stop_event.set()


# ---------------------------------------------------------------------------
# Cliente IPC (usado pela CLI)
# ---------------------------------------------------------------------------

class IPCClient:
    """
    Cliente leve para comunicação com o daemon via Unix socket.
    Usado pelos comandos CLI para obter dados em tempo real.
    """

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        self._socket_path = socket_path
        self._timeout     = timeout

    def send(self, cmd: str, **kwargs: Any) -> dict:
        """
        Envia comando e retorna a resposta como dict.
        Lança ConnectionError se o daemon não estiver rodando.
        """
        import socket as _socket

        request = json.dumps({"cmd": cmd, **kwargs}) + "\n"
        sock    = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        sock.settimeout(self._timeout)

        try:
            sock.connect(self._socket_path)
            sock.sendall(request.encode("utf-8"))

            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if b"\n" in response:
                    break
        except _socket.timeout:
            raise ConnectionError(f"Timeout ao conectar ao daemon ({self._socket_path}).")
        except FileNotFoundError:
            raise ConnectionError(
                f"Daemon não encontrado em {self._socket_path}. "
                "Execute: sudo ekp start"
            )
        except ConnectionRefusedError:
            raise ConnectionError(
                "Daemon não está respondendo. Tente reiniciar: sudo ekp restart"
            )
        finally:
            sock.close()

        try:
            return json.loads(response.decode("utf-8").strip())
        except json.JSONDecodeError:
            raise ConnectionError(f"Resposta inválida do daemon: {response[:100]}")

    def send_stream(
        self,
        cmd: str,
        on_progress: Optional[Callable[[str], None]] = None,
        **kwargs: Any,
    ) -> dict:
        """
        Envia um comando de streaming (scan_quick/scan_full/scan_paths) e
        consome os eventos "progress" via callback até chegar o evento final
        "result", que é retornado. Lança ConnectionError se o daemon não
        estiver rodando ou a conexão cair antes do resultado final.
        """
        import socket as _socket

        request = json.dumps({"cmd": cmd, **kwargs}) + "\n"
        sock    = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        sock.settimeout(self._timeout)

        try:
            sock.connect(self._socket_path)
            sock.sendall(request.encode("utf-8"))
            sock_file = sock.makefile("rb")

            while True:
                line = sock_file.readline()
                if not line:
                    raise ConnectionError(
                        "Conexão encerrada pelo daemon antes do resultado final."
                    )
                try:
                    msg = json.loads(line.decode("utf-8"))
                except json.JSONDecodeError:
                    raise ConnectionError(f"Resposta inválida do daemon: {line[:100]!r}")

                if not msg.get("ok", False):
                    raise ConnectionError(msg.get("error", "Erro desconhecido no daemon."))
                if msg.get("event") == "progress":
                    if on_progress:
                        on_progress(msg.get("data", {}).get("path", ""))
                    continue
                return msg.get("data", {})
        except _socket.timeout:
            raise ConnectionError(f"Timeout ao conectar ao daemon ({self._socket_path}).")
        except FileNotFoundError:
            raise ConnectionError(
                f"Daemon não encontrado em {self._socket_path}. "
                "Execute: sudo ekp start"
            )
        except ConnectionRefusedError:
            raise ConnectionError(
                "Daemon não está respondendo. Tente reiniciar: sudo ekp restart"
            )
        finally:
            sock.close()

    def is_alive(self) -> bool:
        """Verifica se o daemon está rodando."""
        try:
            resp = self.send("ping")
            return resp.get("data") == "pong"
        except (ConnectionError, OSError):
            return False


# ---------------------------------------------------------------------------
# Funções de daemonização
# ---------------------------------------------------------------------------

def _write_pid(pid_file: str) -> None:
    p = Path(pid_file)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(str(os.getpid()))


def _remove_pid(pid_file: str) -> None:
    Path(pid_file).unlink(missing_ok=True)


def _setup_logging(level: str, log_dir: str) -> None:
    import logging.handlers
    numeric = getattr(logging, level.upper(), logging.INFO)

    # Console handler para foreground
    handlers: list[logging.Handler] = [logging.StreamHandler()]

    # Arquivo rotacionado se o diretório existir
    log_path = Path(log_dir) / "daemon.log"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.handlers.RotatingFileHandler(
            str(log_path), maxBytes=10*1024*1024, backupCount=3,
            encoding="utf-8", errors="backslashreplace",
        ))
    except OSError:
        pass

    logging.basicConfig(
        level   = numeric,
        format  = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt = "%Y-%m-%d %H:%M:%S",
        handlers= handlers,
    )


# Prazo extra pedido ao systemd durante o start (Type=notify). 120 s.
STARTUP_EXTEND_TIMEOUT_USEC = 120_000_000


def _notify_systemd(message: str) -> None:
    """Envia notificação para systemd sd_notify se disponível."""
    notify_socket = os.environ.get("NOTIFY_SOCKET")
    if not notify_socket:
        return
    try:
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            if notify_socket.startswith("@"):
                notify_socket = "\0" + notify_socket[1:]
            sock.connect(notify_socket)
            sock.sendall(message.encode())
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Loop principal do daemon
# ---------------------------------------------------------------------------

async def _daemon_loop(config: ConfigManager) -> None:
    """Corrotina principal do daemon."""
    engine     = EKEngine(config)
    pid_file   = config.get("daemon.pid_file",    "/run/ek-protection/daemon.pid")
    socket_path= config.get("daemon.socket_path", "/run/ek-protection/daemon.sock")
    log_dir    = config.get("logs.dir",           "/var/log/ek-protection")

    # Resolve EKP_DATA_DIR
    data_dir = os.environ.get("EKP_DATA_DIR", "")
    if data_dir:
        socket_path = socket_path.replace("/run/ek-protection", data_dir + "/run")
        pid_file    = pid_file.replace("/run/ek-protection",    data_dir + "/run")
        log_dir     = log_dir.replace("/var/log/ek-protection", data_dir + "/log")

    _write_pid(pid_file)

    ipc = IPCServer(socket_path, engine)

    # O start real (watches recursivos + IPC) passou de 30 s na VPS em
    # 26/11 (CPUQuota 25%, ~13 mil diretórios em /tmp): o systemd matou o
    # daemon por timeout 13x seguidas antes do READY=1. Pede mais prazo
    # logo no início; o próprio READY=1 encerra a espera.
    _notify_systemd(f"EXTEND_TIMEOUT_USEC={STARTUP_EXTEND_TIMEOUT_USEC}\nSTATUS=EK-Protection iniciando\n")

    try:
        await engine.start()
        await ipc.start()

        # O updater é o do motor (_init_updater). Até 07/12 o daemon criava
        # um 2º UpdateManager por cima no registro: o `ekp status` lia o 1º
        # (sempre "nunca"/parado) e o engine.stop() parava o errado.
        updater = engine.updater

        # Notifica systemd que estamos prontos
        _notify_systemd("READY=1\nSTATUS=EK-Protection ativo\n")
        logger.info("Daemon pronto. PID=%d, Socket=%s", os.getpid(), socket_path)

        # Loop de atualização automática como task
        # Como task do motor: o engine.stop() cancela e espera o loop antes
        # de seguir (antes ficava solto até o fim do asyncio.run).
        if updater and config.get("signatures.auto_update", True):
            engine.add_task(updater.run_loop(), name="ekp-updater")

        # Aguarda sinal de parada
        await engine.wait()

    finally:
        _notify_systemd("STOPPING=1\n")
        await ipc.stop()
        await engine.stop()
        _remove_pid(pid_file)
        logger.info("Daemon encerrado.")


def run_daemon(config_path: str | None = None) -> None:
    """Entry point do daemon (registrado em pyproject.toml como ekp-daemon)."""
    cfg = ConfigManager(config_path)
    cfg.load()

    log_level = cfg.get("daemon.log_level", "INFO")
    log_dir   = cfg.get("logs.dir", "/var/log/ek-protection")

    data_dir = os.environ.get("EKP_DATA_DIR", "")
    if data_dir:
        log_dir = log_dir.replace("/var/log/ek-protection", data_dir + "/log")

    _setup_logging(log_level, log_dir)
    logger.info("Iniciando EK-Protection Daemon v%s", __version__)
    # O load() roda antes do logging existir, então o aviso dele se perde.
    for issue in cfg.permission_issues:
        logger.critical("Config adulterável: %s", issue)
    if cfg.rejected:
        logger.critical("Config %s IGNORADA, daemon rodando com defaults.", cfg.config_path)
    for issue in cfg.exposure_issues:
        logger.warning("Config exposta: %s (corrija com `chmod 600 %s`).", issue, cfg.config_path)

    try:
        asyncio.run(_daemon_loop(cfg))
    except KeyboardInterrupt:
        logger.info("Daemon interrompido via Ctrl+C.")
    except Exception as exc:
        logger.critical("Erro fatal no daemon: %s", exc, exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    run_daemon()
