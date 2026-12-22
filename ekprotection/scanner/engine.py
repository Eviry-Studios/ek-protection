"""
ekprotection.scanner.engine
=============================
Motor de scan do EK-Protection.

Responsabilidades:
  - Escanear um arquivo individual (scan_file)
  - Scan sob demanda: rápido (quick), completo (full), paths customizados
  - Pipeline por arquivo:
      1. Verifica whitelist (ExceptionManager) → SKIPPED se confiável
      2. Verifica blacklist → THREAT se forçado
      3. Calcula SHA-256
      4. Consulta SignatureDB → THREAT se hash conhecido
      5. Verifica permissões executáveis e localização suspeita
      6. Calcula entropia → alerta se muito alta em executável
      7. Verifica score heurístico base (extensão, ELF, shebang)
      8. Retorna FileScanResult com veredicto e todos os metadados
  - Para ameaças críticas: integração com QuarantineManager
  - Scan paralelo com ThreadPoolExecutor (threads configurável)
  - Emissão de eventos para LogManager

Heurísticas leves implementadas aqui (Patch 8 aprofunda):
  - Executável em /tmp, /dev/shm, /var/tmp
  - Arquivo sem extensão com bit executável
  - Alta entropia (> 7.2) em executável
  - Script com shebang em local suspeito
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import stat as stat_mod
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib            import Path
from typing             import Any, Callable, Iterator, Optional

from ekprotection.config.manager    import ConfigManager
from ekprotection.logs.models       import EventType, LogLevel
from ekprotection.origin.system       import SystemScripts

from .hasher     import sha256_file, is_elf, is_script, file_entropy
from .result     import FileScanResult, ScanReport, ScanVerdict
from .signatures import SignatureDB

logger = logging.getLogger(__name__)

# Diretórios suspeitos para executáveis
_SUSPICIOUS_DIRS = {"/tmp", "/dev/shm", "/var/tmp", "/run/user"}

# Extensões que nunca precisam ser escaneadas
_SKIP_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg",
    ".mp3", ".mp4", ".avi", ".mkv", ".flv", ".wav", ".ogg",
    ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".iso", ".img", ".vmdk",
    ".pyc", ".pyo",
}


def _trusted_link(path: str, depth: int = 0) -> Optional[str]:
    """
    Caminho real de `path` se todo symlink no caminho (inclusive dentro dos
    alvos) for do root ou do próprio daemon. Senão None.

    Quem controla o link pode trocar o alvo depois, por isso só link de dono
    confiável vira prefixo de tradução (ver ScanEngine._quarantine_path).
    """
    if depth > 40:
        return None
    trusted = {0, os.geteuid()}
    cur = "/"
    for part in Path(os.path.abspath(path)).parts[1:]:
        nxt = os.path.join(cur, part)
        try:
            st = os.lstat(nxt)
        except OSError:
            return None
        if stat_mod.S_ISLNK(st.st_mode):
            if st.st_uid not in trusted:
                return None
            target = os.path.join(cur, os.readlink(nxt))
            real = _trusted_link(target, depth + 1)
            if real is None:
                return None
            cur = real
        else:
            cur = nxt
    return os.path.normpath(cur)


def _monitor_root_map(paths: list[str]) -> list[tuple[str, str]]:
    """Pares (configurado, real) dos `monitor.paths` que são/contêm symlink confiável."""
    out = []
    for raw in paths:
        configured = os.path.normpath(os.path.abspath(os.path.expanduser(raw)))
        real = _trusted_link(configured)
        if real is None:
            if os.path.realpath(configured) != configured:
                logger.warning(
                    "monitor.paths %s passa por symlink de dono não confiável; "
                    "ameaças lá dentro não serão auto-quarentenadas", configured,
                )
            continue
        if real != configured:
            out.append((configured, real))
    # prefixo mais longo primeiro (/home/x antes de /home)
    return sorted(out, key=lambda kv: len(kv[0]), reverse=True)


class ScanEngine:
    """
    Motor de scanner sob demanda do EK-Protection.

    Inicializado pelo Engine; exposto via engine.scanner.
    """

    def __init__(
        self,
        config:       ConfigManager,
        sig_db:       Optional[SignatureDB]  = None,
        exc_manager:  Any = None,   # ExceptionManager
        quar_manager: Any = None,   # QuarantineManager
        log_manager:  Any = None,   # LogManager
        heuristic_engine: Any = None,  # HeuristicEngine (Patch 8)
        origin_store: Any = None,      # OriginStore (#737): rótulo "origem: nossa"
        system_scripts: Optional[SystemScripts] = None,  # scripts de boot de pacote
    ) -> None:
        self.config       = config
        self._sig_db      = sig_db
        self._exc         = exc_manager
        self._quar        = quar_manager
        self._log         = log_manager
        self._heuristics      = heuristic_engine
        self._origin          = origin_store
        self._system          = system_scripts or SystemScripts()
        self._threads     = config.get("scanner.threads", 4)
        self._max_size    = config.get("scanner.max_file_size_mb", 512) * 1024 * 1024
        self._entropy_thr = config.get("heuristics.entropy_threshold", 7.2)
        self._auto_quar   = config.get("quarantine.auto_quarantine_critical", True)
        # Arquivo-isca: abrir pra escanear disparava o próprio alerta.
        self._canaries    = {os.path.realpath(os.path.expanduser(c))
                             for c in (config.get("monitor.canary_paths", []) or [])}
        # O FSWatcher reescreve os eventos pro prefixo configurado (/bin, não
        # /usr/bin) e a quarentena recusa caminho com symlink (2026-11-11).
        # Resolvido uma vez aqui, com a config já validada, pra traduzir só o
        # prefixo configurado. O resto do caminho é do dono do arquivo e
        # continua tendo que ser real (2026-11-12).
        self._root_map    = _monitor_root_map(config.get("monitor.paths", []) or [])
        # Mesma detecção repetida: escrever um arquivo gera CREATED (já com
        # conteúdo) + CLOSED, e os dois escaneavam e gravavam threat.detected
        # + scan.match, 4 linhas por arquivo (visto na VPS, 2026-11-18). Só é
        # repetição se path, sha256, veredito, risco, nome e regras forem
        # idênticos dentro da janela: mudou o conteúdo, grava de novo. O scan
        # e a quarentena sempre rodam, só a gravação é pulada. 0 desliga.
        try:
            self._repeat_window = max(0.0, float(
                config.get("scanner.repeat_suppress_seconds", 60) or 0))
        except (TypeError, ValueError):
            self._repeat_window = 60.0
        self._recent_reports: dict[str, tuple[tuple, float]] = {}
        self._recent_lock     = threading.Lock()
        self.suppressed_repeats = 0

    _RECENT_MAX = 4096

    def _is_repeat(self, result: FileScanResult) -> bool:
        """True se esta detecção já foi gravada há menos de `_repeat_window`."""
        if self._repeat_window <= 0 or not result.sha256:
            return False
        h = result.heuristic
        key = (
            result.sha256, result.verdict, result.risk_level, result.threat_name,
            tuple(h.rules_fired) if h is not None else (),
        )
        now = time.monotonic()
        with self._recent_lock:
            prev = self._recent_reports.get(result.path)
            if prev is not None and prev[0] == key and now - prev[1] < self._repeat_window:
                self.suppressed_repeats += 1
                return True
            self._recent_reports[result.path] = (key, now)
            if len(self._recent_reports) > self._RECENT_MAX:
                cutoff = now - self._repeat_window
                for k in [k for k, (_, t) in self._recent_reports.items() if t < cutoff]:
                    del self._recent_reports[k]
                while len(self._recent_reports) > self._RECENT_MAX:
                    self._recent_reports.pop(next(iter(self._recent_reports)))
        return False

    # ------------------------------------------------------------------
    # Scan de arquivo único
    # ------------------------------------------------------------------

    def scan_file(
        self, path: str | Path, heuristic_rules: Optional[frozenset[str]] = None,
        allow_quarantine: bool = True,
    ) -> FileScanResult:
        """
        Escaneia um arquivo e retorna FileScanResult.
        Nunca lança exceção — erros são capturados no result.

        Esta é a operação central do scanner; todos os outros métodos
        chamam esta função para cada arquivo.
        """
        path    = str(path)
        t_start = time.monotonic()

        try:
            result = self._scan_file_inner(path, heuristic_rules)
        except Exception as exc:
            result = FileScanResult(
                path      = path,
                verdict   = ScanVerdict.ERROR,
                error_msg = str(exc),
                scan_ms   = int((time.monotonic() - t_start) * 1000),
            )

        # Origem (#737): conteúdo idêntico a um arquivo do manifesto assinado.
        # SÓ rótulo: veredito, risco, quarentena e log seguem como estavam.
        result = self._label_origin(result)

        # Script de boot de pacote, intacto: rebaixa para médio (sem
        # quarentena), mas continua gravado.
        result = self._downgrade_system_script(result)

        # Auto-quarentena para ameaças críticas
        # allow_quarantine=False: pedido pelo socket por quem não é root. A
        # quarentena remove o arquivo como root, então ele só recebe o laudo.
        if result.is_critical and self._auto_quar and self._quar:
            if allow_quarantine:
                self._auto_quarantine(result)
            else:
                logger.warning(
                    "Quarentena não aplicada (scan pedido sem root): %s", result.path
                )

        # Log da detecção (heurística + scanner), uma vez por detecção
        h = result.heuristic
        if result.is_threat and self._is_repeat(result):
            logger.debug("Detecção repetida, não gravada de novo: %s", result.path)
        else:
            if h is not None and self._heuristics:
                try:
                    if result.origin:
                        self._heuristics.log_result(h, origin=result.origin)
                    else:
                        self._heuristics.log_result(h)
                except Exception:
                    pass
            if result.is_threat:
                self._log_threat(result)

        return result

    def _label_origin(self, result: FileScanResult) -> FileScanResult:
        """Põe ``origin`` em detecção HEURÍSTICA cujo SHA-256 está no manifesto.

        Nunca rotula assinatura conhecida nem blacklist (hash que o operador ou
        o feed marcou como mau não vira "nosso" por constar no manifesto), e
        nunca mexe em veredito/risco: rotular, nunca calar.
        """
        if self._origin is None or not result.is_threat or not result.sha256:
            return result
        if result.threat_type != "Heuristic":
            return result
        try:
            match = self._origin.lookup(result.sha256)
        except Exception as exc:   # falha do manifesto nunca derruba o scan
            logger.warning("origem: falha ao consultar o manifesto: %s", exc)
            return result
        if match is None:
            return result
        return dataclasses.replace(result, origin=match.label)

    def _downgrade_system_script(self, result: FileScanResult) -> FileScanResult:
        """``rm -rf /dev`` do initramfs do próprio sistema não é wiper.

        Só detecção heurística (assinatura e blacklist ficam como estão) e só
        com o conteúdo idêntico ao original de um pacote, ver ``origin.system``.
        Qualquer dúvida ou erro mantém o alerta original.
        """
        h = result.heuristic
        if (result.threat_type != "Heuristic" or h is None or not result.sha256
                or h.sample_sha256 != result.sha256):
            return result
        try:
            label = self._system.label(result.path, result.sha256)
        except Exception as exc:
            logger.warning("origem: falha ao conferir script do sistema: %s", exc)
            return result
        if label is None:
            return result
        return dataclasses.replace(
            result, verdict=ScanVerdict.SUSPICIOUS, risk_level="médio", origin=label,
            heuristic=dataclasses.replace(h, risk_level="médio"),
        )

    def _scan_file_inner(
        self, path: str, heuristic_rules: Optional[frozenset[str]] = None,
    ) -> FileScanResult:
        p = Path(path)

        # --- Verificações básicas ---
        if not p.exists():
            return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                  reason="arquivo não existe")
        if not p.is_file():
            return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                  reason="não é arquivo regular")
        if self._canaries and os.path.realpath(path) in self._canaries:
            return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                  reason="arquivo-isca (monitor.canary_paths)")

        try:
            st        = p.stat()
            file_size = st.st_size
            file_mode = st.st_mode
        except OSError as exc:
            return FileScanResult(path=path, verdict=ScanVerdict.ERROR,
                                  error_msg=f"stat: {exc}")

        # Arquivo muito grande
        if file_size > self._max_size:
            return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                  file_size=file_size,
                                  reason=f"arquivo muito grande ({file_size // 1024 // 1024}MB)")

        # Extensão ignorada
        ext = p.suffix.lower()
        if ext in _SKIP_EXTENSIONS:
            # Verifica blacklist mesmo para extensões ignoradas
            if self._exc and self._exc.is_blacklisted(path=path):
                pass   # continua o scan
            elif is_elf(path) or is_script(path):
                pass   # ELF disfarçado (`update.png`): era pulado aqui e o
                       # H022 nunca via, nem sob demanda (2026-10-26). Idem
                       # script com shebang (`x.png`, `x.gz`) (2026-11-27)
            else:
                return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                      file_size=file_size,
                                      reason=f"extensão ignorada ({ext})")

        # --- Whitelist / Blacklist por path (antes de calcular hash) ---
        if self._exc:
            bl_path = self._exc.check(path=path)
            if bl_path.is_whitelisted():
                return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                      file_size=file_size,
                                      reason=f"whitelist: {bl_path.entry.value if bl_path.entry else 'path'}")  # type: ignore[union-attr]

        # --- Calcula hash ---
        t_hash = time.monotonic()
        try:
            sha256 = sha256_file(path)
        except (OSError, PermissionError) as exc:
            return FileScanResult(path=path, verdict=ScanVerdict.ERROR,
                                  file_size=file_size, error_msg=f"hash: {exc}")

        # --- Whitelist / Blacklist por hash ---
        if self._exc:
            hl = self._exc.check(sha256=sha256)
            if hl.is_whitelisted():
                return FileScanResult(path=path, verdict=ScanVerdict.SKIPPED,
                                      sha256=sha256, file_size=file_size,
                                      reason="whitelist: hash confiável")
            if hl.is_blacklisted():
                return FileScanResult(
                    path=path, verdict=ScanVerdict.THREAT,
                    sha256=sha256, file_size=file_size,
                    threat_name="Blacklist.Hash",
                    threat_type="Blacklist",
                    risk_level="crítico",
                    reason="hash na blacklist de exceções",
                )

        # --- Lookup de assinatura ---
        if self._sig_db:
            sig = self._sig_db.lookup(sha256)
            if sig:
                return FileScanResult(
                    path=path, verdict=ScanVerdict.THREAT,
                    sha256=sha256, file_size=file_size,
                    threat_name=sig["name"],
                    threat_type=sig["threat_type"],
                    risk_level=sig["severity"],
                    reason=f"assinatura conhecida: {sig['name']} [{sig['source']}]",
                    scan_ms=int((time.monotonic() - t_hash) * 1000),
                )

        # --- Heurísticas base ---
        elf_file    = is_elf(path)
        script_file = is_script(path)
        is_exec     = bool(file_mode & (stat_mod.S_IXUSR | stat_mod.S_IXGRP | stat_mod.S_IXOTH))
        entropy_val = file_entropy(path) if (elf_file or is_exec) else None

        risk, reason = self._heuristic_check(
            path, ext, file_size, file_mode,
            is_exec, elf_file, script_file, entropy_val,
        )

        verdict = ScanVerdict.SUSPICIOUS if risk else ScanVerdict.CLEAN

        # --- Heurística avançada (Patch 8) ---
        h_result = None
        if self._heuristics:
            try:
                h_result = self._heuristics.analyze(
                    path, only_rules=heuristic_rules, log=False)
                # Heurística avançada pode elevar o risco
                if h_result.is_suspicious:
                    if h_result.risk_level in ("crítico", "alto") or not risk:
                        risk   = h_result.risk_level
                        reason = h_result.primary_reason or reason
                        # "crítico" vira THREAT (não só SUSPICIOUS) pra
                        # que is_critical/auto-quarentena disparem de
                        # verdade — antes disso, nenhuma detecção
                        # heurística nunca era quarentenada automaticamente
                        # mesmo com quarantine.auto_quarantine_critical=true,
                        # porque is_critical exige verdict==THREAT e este
                        # caminho sempre forçava SUSPICIOUS.
                        verdict = (ScanVerdict.THREAT if h_result.risk_level == "crítico"
                                   else ScanVerdict.SUSPICIOUS)
            except Exception:
                pass

        return FileScanResult(
            path=path, verdict=verdict,
            sha256=sha256, file_size=file_size,
            threat_name="Heuristic.Suspicious" if risk else None,
            threat_type="Heuristic"             if risk else None,
            risk_level=risk,
            reason=reason,
            entropy=entropy_val,
            is_elf=elf_file,
            is_script=script_file,
            scan_ms=int((time.monotonic() - t_hash) * 1000),
            heuristic=h_result,
        )

    def _heuristic_check(
        self,
        path:        str,
        ext:         str,
        size:        int,
        mode:        int,
        is_exec:     bool,
        elf_file:    bool,
        script_file: bool,
        entropy:     Optional[float],
    ) -> tuple[Optional[str], Optional[str]]:
        """
        Heurísticas base. Retorna (risk_level, reason) ou (None, None).
        Patch 8 aprofunda esta análise.
        """
        reasons: list[str] = []
        risk = "baixo"

        p = Path(path)

        # Executável em diretório suspeito
        for d in _SUSPICIOUS_DIRS:
            # Fronteira de diretório: `/tmpfoo/x` e `/run/username` não contam.
            if path.startswith(d + "/"):
                if is_exec or elf_file or script_file:
                    reasons.append(f"executável em {d}")
                    risk = "alto"
                break

        # Alta entropia em executável
        if entropy is not None and entropy > self._entropy_thr:
            reasons.append(f"alta entropia ({entropy:.2f}) — possível packed/cifrado")
            risk = max(risk, "médio", key=lambda r: {"baixo":0,"médio":1,"alto":2,"crítico":3}.get(r,0))

        # ELF sem extensão em local incomum
        if elf_file and ext == "" and not path.startswith(("/usr", "/bin", "/sbin", "/lib")):
            reasons.append("binário ELF sem extensão em local não-padrão")
            risk = max(risk, "médio", key=lambda r: {"baixo":0,"médio":1,"alto":2,"crítico":3}.get(r,0))

        # Arquivo oculto executável
        if p.name.startswith(".") and is_exec:
            reasons.append("arquivo oculto com bit de execução")
            risk = max(risk, "médio", key=lambda r: {"baixo":0,"médio":1,"alto":2,"crítico":3}.get(r,0))

        if not reasons:
            return None, None

        return risk, "; ".join(reasons)

    # ------------------------------------------------------------------
    # Scans de múltiplos arquivos
    # ------------------------------------------------------------------

    def scan_paths(
        self,
        paths:       list[str],
        recursive:   bool                      = True,
        progress_cb: Optional[Callable[[str], None]] = None,
        allow_quarantine: bool                 = True,
    ) -> ScanReport:
        """
        Escaneia uma lista de paths (arquivos ou diretórios).
        progress_cb(path) é chamado antes de cada arquivo.
        """
        report = ScanReport(scan_type="paths")
        files  = list(self._iter_files(paths, recursive))

        with ThreadPoolExecutor(max_workers=self._threads) as pool:
            future_to_path = {
                pool.submit(self.scan_file, f, allow_quarantine=allow_quarantine): f
                for f in files
            }
            for future in as_completed(future_to_path):
                fpath = future_to_path[future]
                if progress_cb:
                    progress_cb(fpath)
                try:
                    result = future.result()
                except Exception as exc:
                    result = FileScanResult(path=fpath, verdict=ScanVerdict.ERROR,
                                            error_msg=str(exc))
                report.add(result)

        report.finish()
        self._log_scan_complete(report)
        return report

    def scan_quick(
        self, progress_cb: Optional[Callable[[str], None]] = None,
        allow_quarantine: bool = True,
    ) -> ScanReport:
        """Scan rápido: apenas os paths configurados em scanner.quick_scan_paths."""
        paths  = self.config.get("scanner.quick_scan_paths", ["/home", "/tmp", "/var/tmp"])
        report = self.scan_paths(paths, recursive=True, progress_cb=progress_cb,
                                 allow_quarantine=allow_quarantine)
        report.scan_type = "quick"
        return report

    def scan_full(
        self, progress_cb: Optional[Callable[[str], None]] = None,
        allow_quarantine: bool = True,
    ) -> ScanReport:
        """Scan completo: paths configurados em monitor.paths."""
        paths  = self.config.get("monitor.paths", ["/home", "/tmp"])
        report = self.scan_paths(paths, recursive=True, progress_cb=progress_cb,
                                 allow_quarantine=allow_quarantine)
        report.scan_type = "full"
        return report

    # ------------------------------------------------------------------
    # Auto-quarentena
    # ------------------------------------------------------------------

    def _quarantine_path(self, path: str) -> str:
        """Troca o prefixo configurado (symlink confiável) pelo real."""
        norm = os.path.normpath(os.path.abspath(path))
        for configured, real in self._root_map:
            if norm == configured or norm.startswith(configured + os.sep):
                return real + norm[len(configured):]
        return path

    def _auto_quarantine(self, result: FileScanResult) -> None:
        """Quarentena automática para ameaças críticas (modo crítico)."""
        if not self._quar or not result.sha256:
            return
        if self._restored_by_user(result):
            logger.warning(
                "Quarentena não reaplicada: o usuário restaurou este arquivo "
                "(o alerta continua): %s", result.path,
            )
            return
        try:
            from ekprotection.quarantine.models import QuarantineReason
            reason_kind = (QuarantineReason.HEURISTIC if result.threat_type == "Heuristic"
                           else QuarantineReason.SIGNATURE_MATCH)
            self._quar.quarantine_file(
                path         = self._quarantine_path(result.path),
                sha256       = result.sha256,
                reason       = reason_kind,
                threat_type  = result.threat_type,
                risk_level   = result.risk_level,
                comment      = f"Auto-quarentena: {result.threat_name}",
                remove_original = True,
            )
            logger.warning("Auto-quarentena: %s [%s]", result.path, result.threat_name)
        except Exception as exc:
            logger.error("Falha na auto-quarentena de %s: %s", result.path, exc)

    def _restored_by_user(self, result: FileScanResult) -> bool:
        """
        Falso positivo restaurado não volta para a quarentena (2026-12-15).

        Só para detecção heurística: assinatura conhecida e blacklist seguem
        quarentenando. Qualquer erro na consulta mantém a quarentena.
        """
        if result.threat_type != "Heuristic":
            return False
        try:
            return self._quar.was_restored(
                result.sha256, self._quarantine_path(result.path)) is True
        except Exception as exc:
            logger.warning("Falha ao consultar restaurações: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    def _log_threat(self, result: FileScanResult) -> None:
        if not self._log:
            return
        try:
            level  = LogLevel.CRITICAL if result.is_critical else LogLevel.WARNING
            etype  = EventType.SCAN_MATCH
            msg    = (
                f"[{result.verdict.value.upper()}] {result.path} "
                f"— {result.threat_name or 'suspeito'} "
                f"[risco: {result.risk_level or '?'}]"
            )
            if result.origin:
                msg += f" — origem: {result.origin}"
            self._log.get_source("scanner").event(
                etype, msg, level=level,
                file_path=result.path, sha256=result.sha256,
            )
        except Exception:
            pass

    def _log_scan_complete(self, report: ScanReport) -> None:
        if not self._log:
            return
        try:
            msg = (
                f"Scan {report.scan_type} concluído: "
                f"{report.scanned_files} escaneados, "
                f"{report.threats_found} ameaças, "
                f"{report.errors} erros, "
                f"{report.duration_ms}ms"
            )
            self._log.get_source("scanner").event(
                EventType.SCAN_COMPLETE, msg, level=LogLevel.INFO
            )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Iteração de arquivos
    # ------------------------------------------------------------------

    @staticmethod
    def _iter_files(paths: list[str], recursive: bool) -> Iterator[str]:
        """Itera sobre arquivos regulares nos paths fornecidos."""
        for raw in paths:
            p = Path(raw)
            # Sem permissão, is_file()/is_dir() levantam e derrubavam o scan
            # inteiro (scan sem root, ERP #25).
            try:
                is_file, is_dir = p.is_file(), p.is_dir()
            except OSError:
                continue
            if is_file:
                yield str(p)
            elif is_dir:
                if recursive:
                    for child in p.rglob("*"):
                        try:
                            # Verifica acesso antes de adicionar
                            if child.is_file():
                                child.stat()
                                yield str(child)
                        except OSError:
                            pass
                else:
                    for child in p.iterdir():
                        if child.is_file():
                            yield str(child)
