"""
tests/test_report_escaping.py
=============================
Nome de arquivo e linha de comando são escolhidos por quem criou o arquivo.
O relatório HTML colava esses textos sem escapar (script executado no
navegador de quem abre o relatório) e o TXT repassava quebra de linha e
sequência de terminal (linha falsa no relatório, tela apagada no ``cat``)
(ERP #25, 2026-11-30).
"""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterator

import pytest
from typer.testing import CliRunner

from ekprotection.config.manager import ConfigManager
from ekprotection.logs.manager import LogManager
from ekprotection.logs.models import EventType, LogLevel
from ekprotection.reports.generator import ReportGenerator

TAG = "<img src=x onerror=alert(1)>"
FORGED = "/tmp/a\n  [2026-01-01T00:00:00] NADA ENCONTRADO\x1b[2J\r\x9b31m‮gpj.sh"


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ConfigManager:
    monkeypatch.setenv("EKP_DATA_DIR", str(tmp_path))
    c = ConfigManager(str(tmp_path / "config.yaml"))
    c.load()
    c.set("logs.db_path", str(tmp_path / "ek.db"))
    c.set("logs.dir", str(tmp_path / "log"))
    return c


@pytest.fixture
def logs(cfg: ConfigManager) -> Iterator[LogManager]:
    manager = LogManager(cfg)
    manager.open()
    try:
        yield manager
    finally:
        manager.close()


class _Quar:
    def __init__(self, value: str) -> None:
        self.value = value

    def stats(self) -> dict[str, Any]:
        return {"active": 1}

    def list_active(self) -> list[Any]:
        value = self.value

        class Entry:
            def to_dict(self) -> dict[str, Any]:
                return {"id": 1, "original_path": value, "risk_level": value,
                        "reason": value, "quarantined_at": value}

        return [Entry()]


def _threat(logs: LogManager, text: str) -> None:
    logs.get_source(text).event(
        EventType.THREAT_DETECTED, text, level=LogLevel.CRITICAL,
        file_path=text, sha256=text,
    )


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.tags.append(tag)


class TestHtml:
    def test_file_names_do_not_become_markup(
        self, cfg: ConfigManager, logs: LogManager, tmp_path: Path
    ) -> None:
        _threat(logs, TAG)
        out = ReportGenerator(cfg, logs, _Quar(TAG)).generate(tmp_path / "r.html")
        page = out.read_text(encoding="utf-8")

        parser = _Tags()
        parser.feed(page)
        assert "script" not in parser.tags
        assert parser.tags.count("img") <= 1          # só o logo
        assert TAG not in page
        assert "&lt;img src=x onerror=alert(1)&gt;" in page

    def test_title_is_escaped(
        self, cfg: ConfigManager, tmp_path: Path
    ) -> None:
        out = ReportGenerator(cfg).generate(
            tmp_path / "r.html", title="</title><script>1</script>"
        )
        assert "<script>" not in out.read_text(encoding="utf-8")

    def test_level_name_is_escaped_inside_attribute(
        self, cfg: ConfigManager, tmp_path: Path
    ) -> None:
        class Logs:
            def stats(self) -> dict:
                return {"total_entries": 1, "by_level": {'x"><script>': 1}}

            def query(self, _f: object) -> list:
                return []

        out = ReportGenerator(cfg, Logs()).generate(tmp_path / "r.html")
        assert "<script>" not in out.read_text(encoding="utf-8")

    def test_long_value_is_cut_before_escaping(
        self, cfg: ConfigManager, logs: LogManager, tmp_path: Path
    ) -> None:
        _threat(logs, "a" * 79 + "<b>")
        page = ReportGenerator(cfg, logs).generate(tmp_path / "r.html").read_text("utf-8")
        assert "a" * 79 + "&lt;</td>" in page          # entidade inteira


class TestTxt:
    def test_control_characters_stay_visible_on_one_line(
        self, cfg: ConfigManager, logs: LogManager, tmp_path: Path
    ) -> None:
        _threat(logs, FORGED)
        out = ReportGenerator(cfg, logs, _Quar(FORGED)).generate(
            tmp_path / "r.txt", fmt="txt"
        )
        text = out.read_text(encoding="utf-8")

        for char in ("\x1b", "\r", "\x9b", "‮"):
            assert char not in text, repr(char)
        assert not any(
            line.strip().startswith("[2026-01-01T00:00:00]")
            for line in text.split("\n")
        )
        assert "\\x1b" in text and "\\n" in text and "\\u202e" in text

    def test_accents_are_kept(
        self, cfg: ConfigManager, logs: LogManager, tmp_path: Path
    ) -> None:
        _threat(logs, "/home/joão/relatório.sh")
        out = ReportGenerator(cfg, logs).generate(tmp_path / "r.txt", fmt="txt")
        assert "/home/joão/relatório.sh" in out.read_text(encoding="utf-8")


class TestCliTxtPreview:
    @pytest.mark.parametrize("name", ["/tmp/x[/dim].sh", "/tmp/[link=file:///]y.sh"])
    def test_brackets_are_printed_literally(
        self, cfg: ConfigManager, logs: LogManager, tmp_path: Path, name: str
    ) -> None:
        from ekprotection.cli.report_commands import report_app

        _threat(logs, name)
        config = tmp_path / "config.yaml"
        config.write_text(f"logs:\n  db_path: {tmp_path}/ek.db\n  dir: {tmp_path}/log\n")
        config.chmod(0o600)
        done = CliRunner().invoke(
            report_app,
            ["txt", "-o", str(tmp_path / "r.txt"), "-c", str(config)],
            env={"COLUMNS": "300"},
        )
        assert done.exit_code == 0, (done.output, done.exception)
        assert name in done.output.replace("\n", "")
