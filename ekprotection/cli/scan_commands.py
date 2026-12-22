"""
ekprotection.cli.scan_commands
================================
Comandos CLI para scan sob demanda.

  ekp scan file <path>   — Escaneia um arquivo específico
  ekp scan quick         — Scan rápido (paths configurados)
  ekp scan full          — Scan completo
  ekp scan paths <...>   — Escaneia paths específicos
  ekp scan signatures    — Info sobre o banco de assinaturas
"""

from __future__ import annotations

import os
import sqlite3
import stat
import time
from pathlib import Path
from typing  import Optional

import typer
from rich.panel    import Panel
from rich.table    import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich          import box

from ekprotection.config.manager   import ConfigManager
from ekprotection.scanner.engine   import ScanEngine
from ekprotection.scanner.result   import FileScanResult, ScanVerdict, ScanReport
from ekprotection.scanner.signatures import SignatureDB
from ._ipc_or_direct import ipc_client
from .display import (
    console, err_console, print_success, print_error, print_warning, print_info,
)

scan_app = typer.Typer(help="Scanner de arquivos sob demanda")

_VERDICT_STYLE = {
    ScanVerdict.CLEAN:      ("✔", "green",   "LIMPO"),
    ScanVerdict.SUSPICIOUS: ("⚠", "yellow",  "SUSPEITO"),
    ScanVerdict.THREAT:     ("☠", "bold red", "AMEAÇA"),
    ScanVerdict.SKIPPED:    ("·", "dim",      "IGNORADO"),
    ScanVerdict.ERROR:      ("✖", "red",      "ERRO"),
}
_RISK_COLOR = {
    "baixo":   "green",
    "médio":   "yellow",
    "alto":    "red",
    "crítico": "bold white on red",
}


def _build_engine(
    config_path: str | None = None,
) -> tuple[ConfigManager, ScanEngine, Optional[SignatureDB]]:
    cfg = ConfigManager(config_path)
    cfg.load()

    sig_raw  = cfg.get("signatures.db_path", "/var/lib/ek-protection/signatures.db")
    data_dir = os.environ.get("EKP_DATA_DIR", "")
    if data_dir:
        sig_raw = sig_raw.replace("/var/lib/ek-protection", data_dir)

    # Sem root o banco costuma ser ilegível (/var/lib/ek-protection é 0750):
    # segue só com a heurística e avisa (stderr, pra não sujar o --json).
    # Só por falta de acesso: banco corrompido não pode passar calado.
    sig_db: Optional[SignatureDB] = SignatureDB(sig_raw)
    try:
        sig_db.open()
    except (OSError, sqlite3.Error) as e:
        if os.access(sig_raw, os.R_OK | os.W_OK):
            raise
        sig_db = None
        err_console.print(
            f"[ekp.warn]⚠[/ekp.warn]  Sem acesso ao banco de assinaturas ({e}): "
            "scan parcial, sem assinaturas/blacklist e só com o que o seu "
            "usuário consegue ler. Para o scan completo use sudo."
        )

    # Tenta carregar ExceptionManager
    exc = None
    try:
        from ekprotection.exceptions.manager import ExceptionManager
        exc = ExceptionManager(cfg)
        exc.open()
    except Exception:
        pass

    # Sem daemon (socket fora do ar ou de outro usuário) o scan direto tem
    # que dar o mesmo veredito que o daemon: sem o HeuristicEngine só sobrava
    # assinatura por hash, e um reverse shell ou dropper `curl | sh` saía
    # LIMPO com código 0 (ERP #25, 2026-12-02). Mesma montagem do
    # `core/engine.py::_init_heuristics`; `heuristics.enabled: false` e
    # `disabled_rules` continuam valendo dentro do próprio HeuristicEngine.
    heur = None
    try:
        from ekprotection.heuristics.engine import HeuristicEngine
        heur = HeuristicEngine(cfg, exc)
    except Exception as e:
        print_warning(f"Heurística indisponível, scan só por assinatura: {e}")

    engine = ScanEngine(cfg, sig_db=sig_db, exc_manager=exc, heuristic_engine=heur)
    return cfg, engine, sig_db


def _print_file_result(result, verbose: bool = False) -> None:
    from ekprotection.scanner.result import FileScanResult
    icon, color, label = _VERDICT_STYLE.get(result.verdict, ("·", "white", "?"))
    fname = Path(result.path).name
    line  = f"  [{color}]{icon} {label:<10}[/{color}]  [ekp.path]{fname}[/ekp.path]"

    if result.is_threat:
        rl    = result.risk_level or "?"
        rc    = _RISK_COLOR.get(rl, "white")
        line += f"  [{rc}]{rl}[/{rc}]  [dim]{result.threat_name or ''}[/dim]"
    elif result.verdict == ScanVerdict.SKIPPED and verbose:
        line += f"  [dim]{result.reason or ''}[/dim]"
    elif result.verdict == ScanVerdict.ERROR:
        line += f"  [red]{result.error_msg or ''}[/red]"

    console.print(line)


def _print_report(report: ScanReport, verbose: bool = False) -> None:
    """Painel de sumário de scan."""
    threats = report.threats

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Campo", style="ekp.label", width=22)
    table.add_column("Valor")

    dur = f"{report.duration_ms}ms" if report.duration_ms else "—"
    table.add_row("Tipo de scan",     report.scan_type)
    table.add_row("Arquivos total",   str(report.total_files))
    table.add_row("Escaneados",       str(report.scanned_files))
    table.add_row("Ignorados",        str(report.skipped_files))
    table.add_row("Erros",            str(report.errors))
    table.add_row("Duração",          dur)
    table.add_row("─" * 20,           "─" * 30)

    if threats:
        table.add_row(
            "Ameaças encontradas",
            f"[bold red]{len(threats)}[/bold red]"
        )
        for t in threats[:10]:
            rl   = t.risk_level or "?"
            rc   = _RISK_COLOR.get(rl, "white")
            name = Path(t.path).name
            table.add_row(
                f"  [{rc}]{rl}[/{rc}]",
                f"[ekp.path]{name}[/ekp.path]  [dim]{t.threat_name or ''}[/dim]"
            )
        if len(threats) > 10:
            table.add_row("  ...", f"[dim]+{len(threats)-10} mais[/dim]")
    else:
        table.add_row("Ameaças", "[green]Nenhuma detectada[/green]")

    border = "red" if threats else "green"
    console.print(Panel(
        table,
        title=f"[ekp.brand]Relatório de Scan — {report.scan_type.upper()}[/ekp.brand]",
        border_style=border,
    ))


def _absolute(path: str) -> str:
    """O daemon tem outra pasta atual: caminho relativo virava "arquivo não
    existe" com código 0, e `scan paths .` varria a pasta do daemon. Sem
    normpath, que resolveria `..` errado depois de um symlink."""
    return path if os.path.isabs(path) else os.path.join(os.getcwd(), path)


def _can_read(path: str) -> bool:
    """False só quando falta permissão; inexistente segue o fluxo normal."""
    try:
        st = os.stat(path)
    except PermissionError:
        return False
    except OSError:
        return True
    need = os.R_OK | os.X_OK if stat.S_ISDIR(st.st_mode) else os.R_OK
    return os.access(path, need, effective_ids=os.access in os.supports_effective_ids)


# ---------------------------------------------------------------------------
# ekp scan file
# ---------------------------------------------------------------------------

def _result_from_ipc_dict(d: dict) -> FileScanResult:
    """Reconstrói um FileScanResult a partir do dict retornado pelo daemon via IPC."""
    from datetime import datetime
    return FileScanResult(
        path=d["path"],
        verdict=ScanVerdict(d["verdict"]),
        sha256=d.get("sha256"),
        file_size=d.get("file_size"),
        threat_name=d.get("threat_name"),
        threat_type=d.get("threat_type"),
        risk_level=d.get("risk_level"),
        reason=d.get("reason"),
        entropy=d.get("entropy"),
        is_elf=d.get("is_elf", False),
        is_script=d.get("is_script", False),
        scanned_at=datetime.fromisoformat(d["scanned_at"]),
        scan_ms=d.get("scan_ms"),
        error_msg=d.get("error_msg"),
    )


@scan_app.command("file")
def cmd_scan_file(
    path:        str           = typer.Argument(..., help="Arquivo a escanear"),
    verbose:     bool          = typer.Option(False, "--verbose", "-v"),
    json_output: bool          = typer.Option(False, "--json"),
    config:      Optional[str] = typer.Option(None, "--config", "-c"),
) -> None:
    """Escaneia um arquivo específico e exibe relatório detalhado."""
    p = Path(path)
    if not _can_read(path):
        print_error(f"Sem permissão para ler {path} (use sudo).")
        raise typer.Exit(2)
    if not p.exists():
        print_error(f"Arquivo não encontrado: {path}")
        raise typer.Exit(1)

    # Tenta o daemon via IPC primeiro (funciona sem sudo mesmo com o banco
    # de assinaturas/exceções pertencendo a root) — mesmo padrão já usado
    # em `ekp logs`/`ekp exceptions list`.
    cfg = ConfigManager(config)
    cfg.load()
    client = ipc_client(cfg)
    if client is not None:
        try:
            resp = client.send("scan_file", path=_absolute(path))
            if resp.get("ok"):
                result = _result_from_ipc_dict(resp["data"])
                _render_scan_file_result(result, json_output)
                if result.is_critical and not json_output:
                    console.print()
                    print_warning("Ameaça crítica detectada! Considere quarentenar:")
                    console.print(f"  [cyan]ekp quarantine list[/cyan]")
                if result.verdict == ScanVerdict.ERROR:
                    raise typer.Exit(2)
                raise typer.Exit(1 if result.is_threat else 0)
            # O daemon só escaneia para o root: sem root, scan aqui mesmo.
            if not resp.get("needs_root"):
                print_error(resp.get("error", "Erro desconhecido no daemon."))
                raise typer.Exit(1)
        except ConnectionError:
            pass  # cai pro acesso direto abaixo

    cfg, engine, sig_db = _build_engine(config)

    with console.status(f"[dim]Escaneando {p.name}...[/dim]"):
        result = engine.scan_file(path)

    if sig_db:
        sig_db.close()

    _render_scan_file_result(result, json_output)

    # Com --json o stdout é só o JSON: o aviso depois quebrava o parse
    # justamente quando o veredito é crítico (achado em 2026-12-02).
    if result.is_critical and not json_output:
        console.print()
        print_warning("Ameaça crítica detectada! Considere quarentenar:")
        console.print(f"  [cyan]ekp quarantine list[/cyan]")

    # Arquivo que não deu pra ler não pode sair com o código de "limpo".
    if result.verdict == ScanVerdict.ERROR:
        raise typer.Exit(2)
    raise typer.Exit(1 if result.is_threat else 0)


def _render_scan_file_result(result, json_output: bool) -> None:
    fname = Path(result.path).name
    if json_output:
        import json
        console.print_json(json.dumps(result.to_dict()))
        return

    icon, color, label = _VERDICT_STYLE.get(result.verdict, ("·", "white", "?"))

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Campo", style="ekp.label", width=22)
    table.add_column("Valor")

    table.add_row("Veredicto",   f"[{color}]{icon} {label}[/{color}]")
    if result.risk_level:
        rc = _RISK_COLOR.get(result.risk_level, "white")
        table.add_row("Nível de risco", f"[{rc}]{result.risk_level.upper()}[/{rc}]")
    table.add_row("Arquivo",     f"[ekp.path]{result.path}[/ekp.path]")
    if result.sha256:
        table.add_row("SHA-256",  f"[ekp.hash]{result.sha256}[/ekp.hash]")
    if result.file_size is not None:
        table.add_row("Tamanho",  f"{result.file_size:,} bytes")
    if result.threat_name:
        table.add_row("Ameaça",   f"[red]{result.threat_name}[/red]")
    if result.threat_type:
        table.add_row("Tipo",     result.threat_type)
    if result.reason:
        table.add_row("Motivo",   result.reason)
    if result.entropy is not None:
        table.add_row("Entropia", f"{result.entropy:.3f}")
    table.add_row("ELF",         "[dim]Sim[/dim]" if result.is_elf    else "[dim]Não[/dim]")
    table.add_row("Script",      "[dim]Sim[/dim]" if result.is_script else "[dim]Não[/dim]")
    if result.scan_ms:
        table.add_row("Tempo",   f"{result.scan_ms}ms")

    console.print(Panel(
        table,
        title=f"[{color}]Scan — {fname}[/{color}]",
        border_style=color if result.is_threat else "cyan",
    ))


# ---------------------------------------------------------------------------
# ekp scan quick / full / paths
# ---------------------------------------------------------------------------

# Nome do comando IPC (streaming, Patch 11) por scan_label da CLI.
_STREAM_CMD = {"quick": "scan_quick", "full": "scan_full", "paths": "scan_paths"}


def _report_from_ipc_dict(d: dict) -> ScanReport:
    """Reconstrói um ScanReport a partir do evento 'result' final do daemon."""
    from datetime import datetime
    return ScanReport(
        scan_type    = d["scan_type"],
        started_at   = datetime.fromisoformat(d["started_at"]),
        finished_at  = datetime.fromisoformat(d["finished_at"]) if d.get("finished_at") else None,
        results      = [_result_from_ipc_dict(r) for r in d.get("results", [])],
        total_files  = d.get("total_files", 0),
        scanned_files= d.get("scanned_files", 0),
        skipped_files= d.get("skipped_files", 0),
        threats_found= d.get("threats_found", 0),
        errors       = d.get("errors", 0),
    )


def _scan_progress() -> Progress:
    return Progress(
        SpinnerColumn(),
        TextColumn("[ekp.brand]Escaneando[/ekp.brand]"),
        BarColumn(),
        TaskProgressColumn(),
        TextColumn("[dim]{task.description}[/dim]"),
        console=console,
        transient=True,
    )


def _run_scan_via_ipc(client, scan_label: str, paths: Optional[list[str]]) -> ScanReport:
    """Pede o scan pro daemon via IPC (streaming), atualizando a barra de
    progresso a cada evento 'progress'. Lança ConnectionError se o daemon
    cair no meio (chamador cai pro scan local direto)."""
    ipc_cmd = _STREAM_CMD[scan_label]
    kwargs  = (
        {"paths": [_absolute(x) for x in paths]} if scan_label == "paths" else {}
    )

    with _scan_progress() as progress:
        task = progress.add_task("", total=None)

        def on_progress(fpath: str) -> None:
            progress.update(task, description=Path(fpath).name[:50])

        data = client.send_stream(ipc_cmd, on_progress=on_progress, **kwargs)

    return _report_from_ipc_dict(data)


def _run_scan(
    scan_label:  str,
    verbose:     bool,
    json_output: bool,
    config:      Optional[str],
    paths:       Optional[list[str]] = None,
) -> None:
    # Tenta o daemon via IPC primeiro (mesmo padrão de `ekp scan file`,
    # `ekp logs`, `ekp exceptions list`) — evita abrir SignatureDB/
    # ExceptionManager local, que exigem sudo. Timeout maior que o padrão
    # porque scans longos passam mais tempo entre um arquivo grande e outro.
    cfg = ConfigManager(config)
    cfg.load()
    client = ipc_client(cfg, timeout=300.0)

    # Path pedido por nome que o usuário não lê: avisa e sai com 2, em vez de
    # "nenhuma ameaça" (ou traceback).
    denied = [x for x in (paths or []) if not _can_read(x)]
    for x in denied:
        print_error(f"Sem permissão para ler {x} (use sudo).")
    if denied:
        paths = [x for x in paths if x not in denied]
        if not paths:
            raise typer.Exit(2)

    report = None
    if client is not None:
        try:
            report = _run_scan_via_ipc(client, scan_label, paths)
        except ConnectionError:
            report = None  # cai pro acesso direto abaixo

    if report is None:
        _, engine, sig_db = _build_engine(config)

        with _scan_progress() as progress:
            task = progress.add_task("", total=None)

            def on_progress(fpath: str) -> None:
                progress.update(task, description=Path(fpath).name[:50])

            if scan_label == "quick":
                report = engine.scan_quick(progress_cb=on_progress)
            elif scan_label == "full":
                report = engine.scan_full(progress_cb=on_progress)
            else:
                report = engine.scan_paths(paths, recursive=True, progress_cb=on_progress)
                report.scan_type = scan_label

        if sig_db:
            sig_db.close()

    if json_output:
        import json
        console.print_json(json.dumps(report.summary()))
        # Mesma convenção de `ekp scan file` (grep/clamscan: exit 1 = achou
        # ameaça) — achado real ao escrever o teste de streaming: o `return`
        # aqui saía antes do `if report.threats_found: raise typer.Exit(1)`
        # abaixo, então `--json` sempre retornava 0 mesmo com ameaça achada.
        raise typer.Exit(1 if report.threats_found else 2 if denied else 0)

    console.print()

    # Mostra ameaças em destaque
    for r in report.threats:
        _print_file_result(r, verbose=True)
    if verbose and not report.threats:
        for r in report.results:
            if r.verdict not in (ScanVerdict.SKIPPED, ScanVerdict.CLEAN):
                _print_file_result(r, verbose=verbose)

    if report.threats:
        console.print()

    _print_report(report, verbose)

    if report.threats_found:
        raise typer.Exit(1)
    if denied:
        raise typer.Exit(2)


@scan_app.command("quick")
def cmd_scan_quick(
    verbose:     bool          = typer.Option(False, "--verbose", "-v"),
    json_output: bool          = typer.Option(False, "--json"),
    config:      Optional[str] = typer.Option(None, "--config", "-c"),
) -> None:
    """Scan rápido dos paths configurados (scanner.quick_scan_paths)."""
    _run_scan("quick", verbose, json_output, config)


@scan_app.command("full")
def cmd_scan_full(
    verbose:     bool          = typer.Option(False, "--verbose", "-v"),
    json_output: bool          = typer.Option(False, "--json"),
    config:      Optional[str] = typer.Option(None, "--config", "-c"),
) -> None:
    """Scan completo de todos os paths monitorados."""
    _run_scan("full", verbose, json_output, config)


@scan_app.command("paths")
def cmd_scan_paths(
    paths:       list[str]     = typer.Argument(..., help="Paths a escanear"),
    verbose:     bool          = typer.Option(False, "--verbose", "-v"),
    json_output: bool          = typer.Option(False, "--json"),
    config:      Optional[str] = typer.Option(None, "--config", "-c"),
) -> None:
    """Escaneia paths específicos (arquivos ou diretórios)."""
    _run_scan("paths", verbose, json_output, config, paths=list(paths))


# ---------------------------------------------------------------------------
# ekp scan signatures
# ---------------------------------------------------------------------------

@scan_app.command("signatures")
def cmd_scan_signatures(
    config:      Optional[str] = typer.Option(None, "--config", "-c"),
    json_output: bool          = typer.Option(False, "--json"),
) -> None:
    """Exibe informações sobre o banco de assinaturas."""
    cfg, _, sig_db = _build_engine(config)
    if sig_db is None:
        raise typer.Exit(2)

    meta  = sig_db.meta()
    count = sig_db.count()
    sig_db.close()

    if json_output:
        import json
        console.print_json(json.dumps({**meta, "count": count}))
        return

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Campo", style="ekp.label", width=22)
    table.add_column("Valor")

    table.add_row("Assinaturas",  str(count))
    table.add_row("Versão",       meta.get("version", "—"))
    table.add_row("Atualizado",   meta.get("updated_at") or "nunca")

    console.print(Panel(
        table,
        title="[ekp.brand]Banco de Assinaturas[/ekp.brand]",
        border_style="cyan",
    ))
    print_info("Para atualizar: [cyan]ekp update signatures[/cyan]  (disponível no Patch 9)")
