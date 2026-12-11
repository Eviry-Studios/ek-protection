"""
ekprotection.core.engine
=========================
Motor principal do EK-Protection.

Subsistemas ativos:
  Patch 1: engine skeleton
  Patch 2: auth  (AuthManager)
  Patch 3: logs  (LogManager)
  Patch 4: monitor (MonitorManager)
  Patch 5: exceptions (ExceptionManager)
  Patch 6+: quarantine, scanner, heuristics, updater...
"""

from __future__ import annotations

import asyncio
import functools
import logging
import os
import signal
import stat as stat_mod
from collections import OrderedDict
from enum import Enum, auto
from typing import Any

from ekprotection import __version__
from ekprotection.config.manager import ConfigManager

logger = logging.getLogger(__name__)


_NO_RESCAN = object()


class EngineState(Enum):
    STOPPED  = auto()
    STARTING = auto()
    RUNNING  = auto()
    STOPPING = auto()
    ERROR    = auto()


class EKEngine:
    def __init__(self, config: ConfigManager) -> None:
        self.config = config
        self.state  = EngineState.STOPPED
        self._subsystems: dict[str, Any]     = {}
        self._tasks:      list[asyncio.Task] = []  # type: ignore[type-arg]
        self._stop_event: asyncio.Event | None = None

        # Referências rápidas
        self.auth:       Any = None
        self.logs:       Any = None
        self.monitor:    Any = None
        self.exceptions:  Any = None
        self.quarantine:  Any = None
        self.scanner:     Any = None
        self.heuristics:  Any = None
        self.updater:     Any = None

        # path -> (inode, tinha bit de exec) do último auto-scan. Serve pra
        # reconhecer o `chmod +x` que vem depois da escrita (ver
        # _is_new_exec_bit). Limitado a _EXEC_SEEN_MAX entradas (LRU).
        self._exec_seen: OrderedDict[str, tuple[int, bool]] = OrderedDict()
        # Mesma coisa pros arquivos que NÃO foram escaneados (sem bit, sem
        # shebang, extensão comum), pra pegar o chmod +x posterior. Separado:
        # arquivo comum não empurra script pra fora do LRU acima.
        self._exec_seen_other: OrderedDict[str, tuple[int, bool]] = OrderedDict()
        # Auto-scan concorrente (2026-11-18). Antes o dispatch do monitor
        # esperava cada scan em série (~25-50 arq/s); sob flood a fila enchia
        # e a isca/arquivo malicioso esperava atrás de milhares de scans.
        # path -> regras do rescan pendente (_NO_RESCAN = nenhum). Um path só
        # tem um scan em voo: evento novo do mesmo path durante o scan vira
        # 1 rescan no fim (o CREATED com conteúdo parcial + CLOSED final não
        # rodam juntos nem disputam a quarentena do mesmo arquivo).
        self._scan_inflight: dict[str, Any] = {}
        self._scan_tasks: set[asyncio.Task] = set()  # type: ignore[type-arg]
        self._scan_sem: asyncio.Semaphore | None = None
        # Sinais do SO (ver _install_signal_handlers).
        self._signal_loop: asyncio.AbstractEventLoop | None = None
        self._prev_signal_handlers: dict[int, Any] = {}

    # ------------------------------------------------------------------
    # Ciclo de vida
    # ------------------------------------------------------------------

    async def start(self) -> None:
        if self.state != EngineState.STOPPED:
            raise RuntimeError(f"Engine já está em estado {self.state.name}.")

        self.state = EngineState.STARTING
        logger.info("EK-Protection Engine iniciando...")

        self._stop_event = asyncio.Event()
        self._install_signal_handlers(asyncio.get_running_loop())

        await self._init_logs()        # Patch 3
        await self._init_auth()        # Patch 2
        await self._init_exceptions()  # Patch 5
        await self._init_monitor()     # Patch 4

        await self._init_quarantine()     # Patch 6
        # Heuristics (Patch 8) precisa iniciar antes do Scanner (Patch 7) —
        # ordem de boot diferente da ordem dos patches de propósito.
        # _init_scanner() lê `self.heuristics` na hora de construir o
        # ScanEngine (`heuristic_engine=self.heuristics`); se rodar antes,
        # captura `None` permanentemente e o motor heurístico de 22 regras
        # nunca é consultado pelo scanner real em nenhum scan depois disso
        # (achado real, tarefa diária 03:00 2026-08-29 — só apareceu ao
        # validar ponta a ponta via monitor real, os testes unitários do
        # scanner sempre injetam heuristic_engine manualmente e não pegavam
        # isso).
        await self._init_heuristics()  # Patch 8
        await self._init_scanner()     # Patch 7
        await self._init_updater()     # Patch 9

        self.state = EngineState.RUNNING
        self._log_sys("SYSTEM_START", f"EK-Protection v{__version__} iniciado. PID={self._get_pid()}")
        logger.info("EK-Protection Engine em execução. PID=%d", self._get_pid())

    async def stop(self) -> None:
        if self.state not in (EngineState.RUNNING, EngineState.STARTING):
            return
        self.state = EngineState.STOPPING
        self._log_sys("SYSTEM_STOP", "EK-Protection encerrando.")

        if self.monitor:
            try: await self.monitor.stop()
            except Exception as e: logger.warning("Erro ao parar monitor: %s", e)

        # Antes de fechar quarentena/logs: scan em voo ainda pode quarentenar.
        await self._drain_auto_scans(timeout=15.0)

        if self.exceptions:
            try: self.exceptions.close()
            except Exception: pass

        if self.updater:
            try: self.updater.stop()
            except Exception: pass

        if self.quarantine:
            try: self.quarantine.close()
            except Exception: pass

        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

        if self.logs:
            try: self.logs.close()
            except Exception: pass

        if self._stop_event:
            self._stop_event.set()

        self._restore_signal_handlers()
        self.state = EngineState.STOPPED
        logger.info("EK-Protection Engine encerrado.")

    async def wait(self) -> None:
        if self._stop_event:
            await self._stop_event.wait()

    # ------------------------------------------------------------------
    # Inicializadores de subsistemas
    # ------------------------------------------------------------------

    async def _init_logs(self) -> None:
        from ekprotection.logs.manager import LogManager
        mgr = LogManager(self.config)
        try:
            mgr.open()
            self.logs = mgr
            self.register("logs", mgr)
        except Exception as exc:
            logger.warning("Logs persistentes indisponíveis: %s", exc)

    async def _init_auth(self) -> None:
        from ekprotection.auth.manager import AuthManager
        auth = AuthManager(self.config)
        self.auth = auth
        self.register("auth", auth)
        try:
            state = auth.hash_state
        except Exception as exc:  # nunca derrubar o boot por causa da auth
            state = "unreadable"
            logger.warning("Erro ao verificar autenticação: %s", exc)
        if state == "missing":
            logger.warning("Autenticação não configurada. Execute: ekp auth setup")
        elif state == "unreadable":
            logger.warning(
                "Arquivo de autenticação ilegível para este usuário (%s). "
                "Operações que pedem senha vão falhar; rode como root ou "
                "aponte EKP_AUTH_FILE.", auth.status().get("hash_file"),
            )

    async def _init_exceptions(self) -> None:
        from ekprotection.exceptions.manager import ExceptionManager
        mgr = ExceptionManager(self.config, self.logs)
        try:
            mgr.open()
            self.exceptions = mgr
            self.register("exceptions", mgr)
            logger.info("ExceptionManager iniciado: %s", mgr.status())
        except Exception as exc:
            logger.error("Erro ao iniciar exceptions: %s", exc)

    async def _init_updater(self) -> None:
        from ekprotection.updater.manager import UpdateManager
        sig_db = self.get_subsystem("sig_db")
        mgr    = UpdateManager(self.config, sig_db=sig_db, log_manager=self.logs)
        mgr.initialize()
        self.updater = mgr
        self.register("updater", mgr)
        logger.debug("UpdateManager registrado.")

    async def _init_heuristics(self) -> None:
        from ekprotection.heuristics.engine import HeuristicEngine
        try:
            heur = HeuristicEngine(self.config, self.exceptions, self.logs)
            self.heuristics = heur
            self.register("heuristics", heur)
            logger.info("HeuristicEngine iniciado: %s", heur.status())
        except Exception as exc:
            logger.error("Erro ao iniciar heuristics: %s", exc)

    async def _init_scanner(self) -> None:
        from ekprotection.scanner.signatures import SignatureDB
        from ekprotection.scanner.engine     import ScanEngine
        import os

        sig_raw  = self.config.get("signatures.db_path",
                                   "/var/lib/ek-protection/signatures.db")
        data_dir = os.environ.get("EKP_DATA_DIR", "")
        if data_dir:
            sig_raw = sig_raw.replace("/var/lib/ek-protection", data_dir)

        origin_store = self._build_origin_store(data_dir)
        try:
            sig_db = SignatureDB(sig_raw)
            sig_db.open()
            engine = ScanEngine(
                self.config,
                sig_db            = sig_db,
                exc_manager       = self.exceptions,
                quar_manager      = self.quarantine,
                log_manager       = self.logs,
                heuristic_engine  = self.heuristics,
                origin_store      = origin_store,
            )
            self.scanner = engine
            self.register("scanner", engine)
            self.register("sig_db",  sig_db)
            logger.info("ScanEngine iniciado. Assinaturas: %d", sig_db.count())
            self._wire_auto_scan()
        except Exception as exc:
            logger.error("Erro ao iniciar scanner: %s", exc)

    def _build_origin_store(self, data_dir: str) -> Any:
        """OriginStore (#737) ou None. Qualquer erro = sem rótulo, daemon sobe."""
        manifest = self.config.get("origin.manifest_path", "") or ""
        pubkey   = self.config.get("origin.pubkey_path", "") or ""
        if not (manifest and pubkey):
            return None
        state = self.config.get("origin.state_path", "/var/lib/ek-protection/origin-state.json")
        if data_dir:
            state = state.replace("/var/lib/ek-protection", data_dir)
        try:
            from ekprotection.origin import OriginStore
            from ekprotection.logs.models import EventType, LogLevel

            def _warn(msg: str) -> None:
                if self.logs:
                    self.logs.get_source("scanner").event(
                        EventType.SYSTEM_ERROR, msg, level=LogLevel.WARNING)

            store = OriginStore(manifest, pubkey, state, on_warning=_warn)
            store.active_version   # carrega agora: o aviso sai no start, não no 1º alerta
            return store
        except Exception as exc:
            logger.error("Erro ao iniciar origin: %s", exc)
            return None

    async def _init_quarantine(self) -> None:
        from ekprotection.quarantine.manager import QuarantineManager
        mgr = QuarantineManager(self.config, self.logs, self.auth)
        try:
            mgr.open()
            self.quarantine = mgr
            self.register("quarantine", mgr)
            logger.info("QuarantineManager iniciado.")
        except Exception as exc:
            logger.error("Erro ao iniciar quarantine: %s", exc)

    async def _init_monitor(self) -> None:
        from ekprotection.monitor.manager import MonitorManager
        mon = MonitorManager(self.config, self.logs)
        self.monitor = mon
        self.register("monitor", mon)
        try:
            await mon.start()
        except Exception as exc:
            logger.error("Erro ao iniciar monitor: %s", exc)

    # ------------------------------------------------------------------
    # Auto-scan (monitor → scanner)
    # ------------------------------------------------------------------

    def _wire_auto_scan(self) -> None:
        """
        Liga o monitor ao scanner: executáveis novos detectados em tempo
        real são escaneados automaticamente, sem esperar um scan sob
        demanda. Antes desta ligação o monitor só observava e logava
        eventos de arquivo, nunca chamava scan_file().
        """
        if not self.monitor or not self.scanner:
            return
        if not self.config.get("monitor.auto_scan_new_executables", True):
            return
        self.monitor.add_callback(self._on_monitor_event_auto_scan_bg)

    async def _on_monitor_event_auto_scan_bg(self, event: Any) -> None:
        """Callback do dispatch: agenda o scan e volta (só espera vaga no
        semáforo, que é o backpressure). Ver _on_monitor_event_auto_scan."""
        await self._on_monitor_event_auto_scan(event, wait=False)

    async def _on_monitor_event_auto_scan(self, event: Any, wait: bool = True) -> None:
        from ekprotection.monitor.events import FileEvent, FileEventKind
        from ekprotection.scanner.hasher import is_runnable_content

        if not isinstance(event, FileEvent) or event.is_dir:
            return
        # DELETED/MODIFIED de propósito fora: MODIFIED dispararia várias
        # vezes durante uma escrita em partes (download), gerando scans
        # duplicados do mesmo arquivo já coberto no CREATED inicial.
        # Exceção: MODIFIED que é o `chmod +x` (IN_ATTRIB chega como
        # MODIFIED no watchdog) de um arquivo já escaneado sem o bit. O scan
        # do CLOSED via `is_executable=False` e o H021 nunca disparava
        # (2026-10-27).
        if event.kind == FileEventKind.MODIFIED:
            # Executável de extensão ignorada (`x.log`) escaneia sempre: o
            # que foi escrito enquanto estava sem o bit nem chegou aqui
            # (chmod -x, troca o conteúdo, chmod +x). Raro em sistema são.
            if (not event.unignored_by_exec
                    and not self._is_new_exec_bit(event.path)):
                return
        elif event.kind not in (
            FileEventKind.CREATED,
            FileEventKind.CLOSED,
            FileEventKind.MOVED,
            FileEventKind.EXECUTED,
        ):
            return
        # Vazio no IN_CREATE = open() de quem ainda vai escrever; o scan
        # útil vem no CLOSED. (Com o polling observer não há CLOSED, mas o
        # polling só vê o arquivo depois que ele já tem conteúdo.)
        if event.kind == FileEventKind.CREATED and event.size == 0:
            return
        loop = asyncio.get_running_loop()
        # A extensão é escolha do atacante: ELF, shebang e bit de execução
        # decidem também (2026-11-27: `kworker.1`, `x.cgi`, `x.js` com +x
        # nunca eram escaneados em tempo real).
        rules = None
        if event.is_executable_extension:
            pass
        # No executor, não no loop: I/O aqui parava IPC/iscas/dispatch inteiros
        # (FIFO `x.png` travou o daemon, 2026-11-14). Só 4 bytes lidos.
        elif await loop.run_in_executor(None, is_runnable_content, event.path):
            # ELF com extensão de imagem/texto/config (`/tmp/update.png`,
            # `x.json`): pela extensão nunca era escaneado, ou só com H024,
            # e o H022 (disfarce) nunca rodava em tempo real (2026-10-26).
            pass
        elif (event.is_config_extension
                and self.config.get("monitor.auto_scan_configs", True)):
            # Só H024: as 23 regras em config davam 3,5% de suspeito nos
            # configs reais da VPS (ver _RE_MINER_HINT em heuristics/rules.py).
            from ekprotection.heuristics.rules import CONFIG_AUTOSCAN_RULES
            rules = CONFIG_AUTOSCAN_RULES
        elif not self._has_exec_bit(event.path):
            # Sem bit: sem shebang o shell só roda com `sh arquivo`. Guarda o
            # estado pra escanear se vier um chmod +x.
            self._remember_exec_state(event.path, self._exec_seen_other)
            return

        self._remember_exec_state(event.path)
        path = event.path
        if path in self._scan_inflight:
            prev = self._scan_inflight[path]
            self._scan_inflight[path] = (
                rules if prev is _NO_RESCAN
                else None if prev is None or rules is None
                else prev | rules
            )
            if wait:
                await self._wait_path_scan(path)
            return
        self._scan_inflight[path] = _NO_RESCAN
        sem = self._auto_scan_semaphore()
        try:
            await sem.acquire()
        except BaseException:
            self._scan_inflight.pop(path, None)
            raise
        task = loop.create_task(self._auto_scan_worker(path, rules, sem))
        self._scan_tasks.add(task)
        task.add_done_callback(self._scan_tasks.discard)
        if wait:
            await asyncio.shield(task)

    def _auto_scan_semaphore(self) -> asyncio.Semaphore:
        if self._scan_sem is None:
            try:
                n = int(self.config.get("monitor.auto_scan_concurrency", 4))
            except (TypeError, ValueError):
                n = 4
            self._scan_sem = asyncio.Semaphore(max(1, min(n, 16)))
        return self._scan_sem

    async def _auto_scan_worker(
        self, path: str, rules: Any, sem: asyncio.Semaphore,
    ) -> None:
        loop = asyncio.get_running_loop()
        try:
            while True:
                scan = (functools.partial(self.scanner.scan_file, path, heuristic_rules=rules)
                        if rules is not None else functools.partial(self.scanner.scan_file, path))
                try:
                    await loop.run_in_executor(None, scan)
                except Exception as exc:
                    logger.error("Erro no auto-scan de %s: %s", path, exc)
                pending = self._scan_inflight.get(path, _NO_RESCAN)
                if pending is _NO_RESCAN:
                    break
                rules = pending
                self._scan_inflight[path] = _NO_RESCAN
        finally:
            self._scan_inflight.pop(path, None)
            sem.release()

    async def _wait_path_scan(self, path: str) -> None:
        for t in list(self._scan_tasks):
            # O worker do path é o único em voo pra ele; esperar todos os
            # tasks atuais é mais simples e só é usado no modo wait=True.
            await asyncio.shield(t)

    async def _drain_auto_scans(self, timeout: float) -> None:
        tasks = list(self._scan_tasks)
        if not tasks:
            return
        done, pending = await asyncio.wait(tasks, timeout=timeout)
        if pending:
            logger.warning("%d auto-scan(s) ainda em voo no stop; cancelados.", len(pending))
            for t in pending:
                t.cancel()

    _EXEC_SEEN_MAX = 4096
    _EXEC_BITS = stat_mod.S_IXUSR | stat_mod.S_IXGRP | stat_mod.S_IXOTH

    def _has_exec_bit(self, path: str) -> bool:
        try:
            mode = os.stat(path).st_mode
        except OSError:
            return False
        return stat_mod.S_ISREG(mode) and bool(mode & self._EXEC_BITS)

    def _remember_exec_state(
        self, path: str, cache: OrderedDict[str, tuple[int, bool]] | None = None,
    ) -> None:
        try:
            st = os.stat(path)
        except OSError:
            return
        if cache is None:
            cache = self._exec_seen
        # Um path vive num cache só (vale o estado mais recente).
        self._exec_seen.pop(path, None)
        self._exec_seen_other.pop(path, None)
        cache[path] = (st.st_ino, bool(st.st_mode & self._EXEC_BITS))
        if len(cache) > self._EXEC_SEEN_MAX:
            cache.popitem(last=False)

    def _is_new_exec_bit(self, path: str) -> bool:
        """True só se o arquivo já foi visto sem bit de exec e agora tem.
        MODIFIED de escrita (bit não mudou) e arquivo nunca visto continuam
        ignorados: medido em 2026-10-27, ver EK-Protection.md."""
        prev = self._exec_seen.get(path) or self._exec_seen_other.get(path)
        if prev is None or prev[1]:
            return False
        try:
            st = os.stat(path)
        except OSError:
            return False
        return st.st_ino == prev[0] and bool(st.st_mode & self._EXEC_BITS)

    # ------------------------------------------------------------------
    # Utilitários
    # ------------------------------------------------------------------

    def _log_sys(self, attr: str, msg: str) -> None:
        if not self.logs:
            return
        try:
            from ekprotection.logs.models import EventType, LogLevel
            etype = getattr(EventType, attr)
            self.logs.get_source("engine").event(etype, msg, level=LogLevel.INFO)
        except Exception:
            pass

    def add_task(self, coro: Any, name: str) -> "asyncio.Task":  # type: ignore[type-arg]
        """Task de longa duração do daemon, cancelada e aguardada no stop()."""
        task = asyncio.create_task(coro, name=name)
        self._tasks.append(task)
        return task

    def register(self, name: str, subsystem: Any) -> None:
        self._subsystems[name] = subsystem
        logger.debug("Subsistema registrado: %s", name)

    def get_subsystem(self, name: str) -> Any:
        return self._subsystems.get(name)

    # ------------------------------------------------------------------
    # Sinais do sistema
    # ------------------------------------------------------------------
    #
    # Antes (até 2026-12-04) usava loop.add_signal_handler. Ali o sinal só
    # chega ao asyncio como 1 byte escrito no self-pipe do loop, o mesmo
    # socketpair que recebe 1 byte por call_soon_threadsafe. O fs_watcher faz
    # 1 call_soon_threadsafe por evento: sob enxurrada, com o loop atrasado, o
    # pipe (poucas centenas de bytes) enche, a escrita do SIGTERM falha com
    # "Exception ignored when trying to write to the signal wakeup fd ...
    # BlockingIOError: [Errno 11]" e o asyncio NUNCA vê o sinal. Foi o que
    # aconteceu no restart da VPS em 04/12: o daemon ignorou o SIGTERM e o
    # systemd o matou com SIGKILL 30 s depois (sem drenar scans, sem fechar
    # quarentena/logs). Também perderia `systemctl reload` (SIGHUP).
    #
    # Agora o sinal tem handler Python próprio. O CPython guarda "sinal
    # chegou" numa flag que não depende do pipe e roda o handler na thread
    # principal (a do loop); o handler só agenda o callback no loop.

    def _install_signal_handlers(self, loop: asyncio.AbstractEventLoop) -> None:
        # SIGHUP é o que `systemctl reload` manda (ExecReload do
        # deploy/ek-protection.service). Sem handler, a ação padrão do kernel
        # mata o processo, sem log, e o systemd não reinicia: Restart=on-failure
        # conta morte por SIGHUP como saída limpa (achado 2026-11-09).
        self._signal_loop = loop
        self._prev_signal_handlers = {}
        for sig, cb in ((signal.SIGINT, self._handle_signal),
                        (signal.SIGTERM, self._handle_signal),
                        (signal.SIGHUP, self._handle_reload_signal)):
            prev = signal.signal(sig, functools.partial(self._on_os_signal, cb))
            self._prev_signal_handlers[sig] = prev

    def _on_os_signal(self, callback: Any, signum: int, frame: Any) -> None:
        loop = self._signal_loop
        if loop is not None and not loop.is_closed():
            # Se o pipe estiver cheio, a escrita de "acordar" falha em
            # silêncio, mas o callback já está na fila do loop, e um pipe
            # cheio já acorda o select() por si só.
            loop.call_soon_threadsafe(callback)
            return
        # Loop já fechado (motor fora do ar): devolve o sinal a quem
        # tratava antes, para um SIGTERM não ser engolido.
        prev = self._prev_signal_handlers.get(signum, signal.SIG_DFL)
        signal.signal(signum, prev if prev is not None else signal.SIG_DFL)
        if callable(prev):
            prev(signum, frame)
        elif prev != signal.SIG_IGN:
            signal.raise_signal(signum)

    def _restore_signal_handlers(self) -> None:
        for sig, prev in self._prev_signal_handlers.items():
            cur = signal.getsignal(sig)
            # Só desfaz o que ainda é nosso.
            if isinstance(cur, functools.partial) and cur.func == self._on_os_signal:
                try:
                    signal.signal(sig, prev if prev is not None else signal.SIG_DFL)
                except (ValueError, OSError):
                    pass
        self._prev_signal_handlers = {}
        self._signal_loop = None

    def _handle_signal(self) -> None:
        logger.info("Sinal de parada recebido.")
        if self._stop_event:
            self._stop_event.set()

    def _handle_reload_signal(self) -> None:
        logger.info("SIGHUP recebido: recarregando config.")
        try:
            self.reload()
        except Exception as exc:
            logger.error("Falha ao recarregar config: %s", exc, exc_info=True)

    def reload(self) -> dict[str, Any]:
        """Relê o config do disco e aplica o que dá pra aplicar a quente.

        Hoje só `monitor.canary_paths`. O resto (paths do monitor, scanner,
        heurística...) é listado em `restart_required` e segue com o valor do
        boot. Config recusada (adulterável, ver config_permission_issues) não é
        aplicada: as iscas atuais continuam, senão quem consegue deixar o
        arquivo gravável desligaria todas as iscas com um reload.
        """
        fresh = ConfigManager(self.config.config_path).load()
        if fresh.rejected:
            msg = (f"Reload recusado: config {self.config.config_path} adulterável "
                   f"({'; '.join(fresh.permission_issues)}). Mantendo a config atual.")
            logger.critical(msg)
            self._log_sys("CONFIG_CHANGE", msg)
            return {"applied": False, "reason": "rejected", "issues": fresh.permission_issues}

        key = "monitor.canary_paths"
        new_canaries = list(fresh.get(key, []) or [])
        self.config.set(key, new_canaries)
        diff: dict[str, list[str]] = {"added": [], "removed": []}
        if self.monitor:
            diff = self.monitor.reload_canaries(new_canaries)

        restart = sorted(
            sec for sec in set(fresh.data) | set(self.config.data)
            if fresh.data.get(sec) != self.config.data.get(sec)
        )
        if restart:
            logger.warning("Reload: mudança em %s só vale depois de reiniciar o daemon.",
                           ", ".join(restart))
        msg = (f"Config recarregada: iscas +{len(diff['added'])} -{len(diff['removed'])}"
               + (f"; exige restart: {', '.join(restart)}" if restart else ""))
        self._log_sys("CONFIG_CHANGE", msg)
        return {"applied": True, "canaries": diff, "restart_required": restart,
                "exposure_issues": fresh.exposure_issues}

    @staticmethod
    def _get_pid() -> int:
        import os
        return os.getpid()

    @property
    def is_running(self) -> bool:
        return self.state == EngineState.RUNNING

    def status(self) -> dict[str, Any]:
        s: dict[str, Any] = {
            "state":      self.state.name,
            "subsystems": list(self._subsystems.keys()),
            "pid":        self._get_pid(),
            "version":    __version__,
        }
        if self.auth:       s["auth"]       = self.auth.status()
        if self.logs:
            try:            s["logs"]       = self.logs.stats()
            except Exception: pass
        if self.monitor:    s["monitor"]    = self.monitor.status()
        if self.exceptions:  s["exceptions"]  = self.exceptions.status()
        if self.quarantine:
            try: s["quarantine"] = self.quarantine.stats()
            except Exception: pass
        if self.scanner:
            sig = self.get_subsystem('sig_db')
            s["scanner"] = {"signatures": sig.count() if sig else 0}
        if self.heuristics: s["heuristics"] = self.heuristics.status()
        if self.updater:    s["updater"]    = self.updater.status()
        return s
