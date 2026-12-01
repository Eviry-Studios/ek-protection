"""
ekprotection.textsafe
=======================
Texto que dá pra gravar e transmitir, vindo de nomes de arquivo e processos.

No Linux um nome é uma sequência de bytes. O Python representa byte fora de
UTF-8 como surrogate (``\\udcff``), que nem SQLite, nem arquivo UTF-8, nem o
socket aceitam: um arquivo ``x-\\xff.sh`` fazia a gravação da detecção e a
quarentena falharem (2026-11-30). Aqui o byte vira o texto ``\\xff``.

A conversão é só para exibir e gravar. Quem abre ou apaga arquivo continua
usando o caminho original.
"""

from __future__ import annotations

from typing import Any


def safe_text(value: str) -> str:
    """Devolve ``value`` codificável em UTF-8; texto normal volta igual."""
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        pass
    try:
        raw = value.encode("utf-8", "surrogateescape")   # bytes originais
    except UnicodeEncodeError:                           # surrogate solto
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    return raw.decode("utf-8", "backslashreplace")


def safe_obj(value: Any) -> Any:
    """``safe_text`` em todas as strings de dicts/listas (extra, respostas)."""
    if isinstance(value, str):
        return safe_text(value)
    if isinstance(value, dict):
        return {safe_obj(k): safe_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [safe_obj(v) for v in value]
    return value
