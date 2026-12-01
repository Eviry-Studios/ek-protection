"""
ekprotection.main
==================
Entry point do EK-Protection.

Invocado via:
  ekp <comando>           (após pip install -e .)
  python -m ekprotection  (desenvolvimento)
"""

from __future__ import annotations

import sys


def _tolerate_odd_names() -> None:
    """Nome de arquivo com byte fora de UTF-8 não pode derrubar o comando."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def main() -> None:
    """Entry point principal registrado no pyproject.toml."""
    _tolerate_odd_names()
    from ekprotection.cli.app import app
    app()


def run() -> None:
    """Alias para uso como python -m ekprotection."""
    main()


if __name__ == "__main__":
    main()
