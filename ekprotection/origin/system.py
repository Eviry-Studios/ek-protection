"""
ekprotection.origin.system
============================
Reconhece script de boot do próprio sistema, para não tratar como ameaça
crítica o que o ``update-initramfs`` faz a cada kernel novo.

O ``mkinitramfs`` copia (``cp -p``) os scripts de
``/usr/share/initramfs-tools/scripts`` para
``/var/tmp/mkinitramfs_XXXXXX/scripts``. O ``init-bottom/udev`` tem um
``rm -rf /dev`` legítimo: a cópia saía CRITICAL e, com a quarentena ligada,
seria removida no meio da montagem da imagem de boot.

A liberação é por **conteúdo**, nunca por pasta (qualquer usuário cria um
``/var/tmp/mkinitramfs_x``). Exige, ao mesmo tempo:

1. o caminho é o do original ou o de uma cópia do mkinitramfs, com o mesmo
   caminho relativo;
2. o original é arquivo regular do root, sem escrita de grupo/outros, sem
   symlink, assim como as pastas dele;
3. o original continua como o pacote instalou (md5 em ``*.md5sums`` do dpkg):
   script plantado ou editado em ``/usr/share`` não passa;
4. o SHA-256 analisado é o do original.

``/etc/initramfs-tools/scripts`` fica de fora de propósito: é script local,
sem pacote para conferir.
"""

from __future__ import annotations

import glob
import hashlib
import os
import re
import stat as stat_mod
from typing import Optional

SCRIPTS_ROOT = "/usr/share/initramfs-tools/scripts"
DPKG_INFO    = "/var/lib/dpkg/info"

BUILD_DIRS = ("/var/tmp", "/tmp")   # onde o mktemp do mkinitramfs cria a árvore

_RE_BUILD_COPY = re.compile(r"mkinitramfs_[A-Za-z0-9]{6}/scripts/(.+)")
_MAX_SCRIPT    = 1024 * 1024


class SystemScripts:
    """Consulta se um arquivo é script de initramfs intacto de um pacote."""

    def __init__(
        self,
        scripts_root: str = SCRIPTS_ROOT,
        dpkg_info:    str = DPKG_INFO,
        owner_uid:    int = 0,
        build_dirs:   tuple[str, ...] = BUILD_DIRS,
    ) -> None:
        self._root  = os.path.normpath(scripts_root)
        self._info  = os.path.normpath(dpkg_info)
        self._owner = owner_uid
        self._build = tuple(os.path.normpath(d) + "/" for d in build_dirs)

    def label(self, path: str, sha256: Optional[str]) -> Optional[str]:
        """Rótulo de origem, ou None se qualquer condição falhar."""
        rel = self._relative(path)
        if rel is None or not sha256:
            return None
        reference = os.path.join(self._root, rel)
        data = self._read_trusted(reference, self._root)
        if data is None or hashlib.sha256(data).hexdigest() != sha256:
            return None
        if not self._packaged(reference, data):
            return None
        return f"sistema (script de pacote intacto: {reference})"

    def _relative(self, path: str) -> Optional[str]:
        if path.startswith(self._root + "/"):
            rel = path[len(self._root) + 1:]
        else:
            prefix = next((d for d in self._build if path.startswith(d)), None)
            m = _RE_BUILD_COPY.fullmatch(path[len(prefix):]) if prefix else None
            if m is None:
                return None
            rel = m.group(1)
        if any(part in ("", ".", "..") for part in rel.split("/")):
            return None
        return rel

    def _trusted_stat(self, st: os.stat_result) -> bool:
        return st.st_uid == self._owner and not st.st_mode & (stat_mod.S_IWGRP | stat_mod.S_IWOTH)

    def _read_trusted(self, path: str, top: str) -> Optional[bytes]:
        """Conteúdo de `path` se ele e as pastas até `top` forem confiáveis."""
        try:
            current = top
            parts = os.path.relpath(path, top).split(os.sep)
            for part in parts[:-1] + [None]:
                st = os.lstat(current)
                if not (stat_mod.S_ISDIR(st.st_mode) and self._trusted_stat(st)):
                    return None
                if part is not None:
                    current = os.path.join(current, part)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as fh:
                st = os.fstat(fh.fileno())
                if not (stat_mod.S_ISREG(st.st_mode) and self._trusted_stat(st)):
                    return None
                data = fh.read(_MAX_SCRIPT + 1)
        except (OSError, ValueError):
            return None
        return data if len(data) <= _MAX_SCRIPT else None

    def _packaged(self, reference: str, data: bytes) -> bool:
        """True se algum pacote instalou `reference` com exatamente `data`."""
        digest = hashlib.md5(data, usedforsecurity=False).hexdigest()
        wanted = f"{digest}  {reference.lstrip('/')}".encode()
        for listing in glob.glob(os.path.join(self._info, "*.md5sums")):
            content = self._read_trusted(listing, self._info)
            if content is not None and wanted in content.splitlines():
                return True
        return False
