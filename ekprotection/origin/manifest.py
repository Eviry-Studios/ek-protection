"""
ekprotection.origin.manifest
============================
Manifesto assinado: lista SHA-256 dos arquivos de um commit nosso, com versão
e validade, assinada em Ed25519.

Regras de segurança (estudo #714, seção 3):

1. Rotular, nunca calar. Este módulo só diz "o conteúdo é nosso"; quem decide o
   que fazer com o alerta é o ScanEngine, e ele continua emitindo tudo.
2. Casa SÓ por conteúdo exato (SHA-256). Nome, caminho e dono não entram.
3. Manifesto sem assinatura válida, vencido ou mais antigo que o último aceito
   é IGNORADO, e o daemon avisa (troca por manifesto velho = rollback).
4. A chave privada nunca fica na VPS: aqui só se lê a chave PÚBLICA. As funções
   de assinatura existem para a máquina de quem assina e para os testes.
5. Nada aqui libera quarentena nem execução.

Formato do arquivo (JSON, ``manifest.json``)::

    {"format": 1,
     "payload":   "<base64 do JSON do manifesto>",
     "signature": "<base64 da assinatura Ed25519 dos bytes de payload>"}

A assinatura cobre os BYTES do payload exatamente como estão no arquivo, então
não há canonicalização de JSON para errar.

Payload (JSON)::

    {"format": 1, "version": 3,
     "issued_at": "2026-12-09T12:00:00Z", "expires_at": "2027-03-09T12:00:00Z",
     "source": {"repo": "ek-protection", "commit": "abc123..."},
     "files": [{"path": "ekprotection/daemon.py", "sha256": "<64 hex>"}, ...]}

O ``path`` é só informativo (aparece no resumo); a busca é pelo hash.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

logger = logging.getLogger("ekprotection.origin")

FORMAT = 1
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024   # manifesto maior que isso = ignorado
_MAX_FILES = 200_000


class ManifestError(Exception):
    """Manifesto inválido (assinatura, formato, validade ou versão)."""


# ---------------------------------------------------------------------------
# Chaves
# ---------------------------------------------------------------------------

def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Par novo. Nos testes, gerado dentro do teste; em produção, fora da VPS."""
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def load_public_key(path: str | os.PathLike) -> Ed25519PublicKey:
    """Lê a chave pública de um arquivo: PEM, ou 32 bytes em hex/base64."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ManifestError(f"chave pública ilegível: {exc}") from exc
    if len(raw) > 4096:
        raise ManifestError("chave pública grande demais")
    text = raw.strip()
    try:
        if text.startswith(b"-----BEGIN"):
            key = serialization.load_pem_public_key(text)
            if not isinstance(key, Ed25519PublicKey):
                raise ManifestError("a chave pública não é Ed25519")
            return key
        for decode in (lambda t: bytes.fromhex(t.decode("ascii")),
                       lambda t: base64.b64decode(t, validate=True)):
            try:
                b = decode(text)
            except (ValueError, binascii.Error, UnicodeDecodeError):
                continue
            if len(b) == 32:
                return Ed25519PublicKey.from_public_bytes(b)
    except ManifestError:
        raise
    except Exception as exc:  # PEM quebrado etc.
        raise ManifestError(f"chave pública inválida: {exc}") from exc
    raise ManifestError("chave pública inválida (esperado PEM ou 32 bytes em hex/base64)")


def public_key_pem(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


# ---------------------------------------------------------------------------
# Geração e assinatura (máquina de quem assina; nunca a VPS)
# ---------------------------------------------------------------------------

def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ManifestError("data inválida no manifesto")
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ManifestError(f"data inválida no manifesto: {value!r}") from exc
    return dt.replace(tzinfo=timezone.utc)


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, timeout=120).stdout


def files_of_commit(repo: str | os.PathLike, commit: str) -> tuple[str, list[dict]]:
    """(commit completo, [{path, sha256}]) dos arquivos regulares do commit.

    Lê o conteúdo do git (``git cat-file``), não do disco: o que se assina é o
    commit, não a árvore de trabalho.
    """
    import hashlib

    repo = Path(repo)
    try:
        full = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
        listing = _git(repo, "ls-tree", "-r", "-z", "--full-tree", full)
    except (subprocess.SubprocessError, OSError) as exc:
        raise ManifestError(f"git falhou para o commit {commit!r}: {exc}") from exc
    files: list[dict] = []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        meta, _, name = entry.partition(b"\t")
        mode, otype, blob = meta.decode().split()
        if otype != "blob" or mode == "120000":   # só arquivo regular (sem symlink)
            continue
        data = _git(repo, "cat-file", "blob", blob)
        files.append({"path": name.decode("utf-8", "surrogateescape"),
                      "sha256": hashlib.sha256(data).hexdigest()})
    return full, files


def build_manifest(
    files: list[dict],
    *,
    version: int,
    valid_days: float = 90,
    issued_at: Optional[datetime] = None,
    expires_at: Optional[datetime] = None,
    repo: str = "",
    commit: str = "",
) -> bytes:
    """Monta os bytes do payload (JSON). ``files`` = [{path, sha256}]."""
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ManifestError("versão deve ser inteiro >= 1")
    issued = issued_at or datetime.now(timezone.utc)
    expires = expires_at or (issued + timedelta(days=valid_days))
    if expires <= issued:
        raise ManifestError("validade deve ser depois da emissão")
    clean: list[dict] = []
    for f in files:
        h = str(f.get("sha256", "")).lower()
        if not _HEX64.match(h):
            raise ManifestError(f"sha256 inválido para {f.get('path')!r}")
        clean.append({"path": str(f.get("path", "")), "sha256": h})
    payload = {
        "format": FORMAT, "version": version,
        "issued_at": _iso(issued), "expires_at": _iso(expires),
        "source": {"repo": repo, "commit": commit},
        "files": clean,
    }
    return json.dumps(payload, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii")


def sign_manifest(payload: bytes, private_key: Ed25519PrivateKey) -> bytes:
    """Envelope assinado (bytes do ``manifest.json``)."""
    sig = private_key.sign(payload)
    env = {"format": FORMAT,
           "payload": base64.b64encode(payload).decode("ascii"),
           "signature": base64.b64encode(sig).decode("ascii")}
    return (json.dumps(env, indent=2) + "\n").encode("ascii")


# ---------------------------------------------------------------------------
# Verificação
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OriginMatch:
    version: int
    path:    str          # caminho informativo dentro do manifesto

    @property
    def label(self) -> str:
        return f"nossa (manifesto v{self.version})"


@dataclass(frozen=True)
class _Verified:
    version:    int
    issued_at:  datetime
    expires_at: datetime
    commit:     str
    hashes:     dict      # sha256 -> path informativo


def verify_manifest(
    envelope: bytes, public_key: Ed25519PublicKey, *, now: Optional[datetime] = None,
) -> _Verified:
    """Confere formato, assinatura e validade. Levanta ManifestError."""
    if len(envelope) > _MAX_MANIFEST_BYTES:
        raise ManifestError("manifesto grande demais")
    try:
        env = json.loads(envelope)
        if not isinstance(env, dict) or env.get("format") != FORMAT:
            raise ManifestError("formato de manifesto desconhecido")
        payload = base64.b64decode(env["payload"], validate=True)
        signature = base64.b64decode(env["signature"], validate=True)
    except ManifestError:
        raise
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise ManifestError(f"manifesto malformado: {exc}") from exc

    # A assinatura vem ANTES de qualquer confiança no conteúdo.
    try:
        public_key.verify(signature, payload)
    except InvalidSignature as exc:
        raise ManifestError("assinatura inválida") from exc

    try:
        data = json.loads(payload)
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise ManifestError("payload com formato desconhecido")
        version = data["version"]
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ManifestError("versão inválida")
        issued = _parse_iso(data["issued_at"])
        expires = _parse_iso(data["expires_at"])
        files = data["files"]
        if not isinstance(files, list) or len(files) > _MAX_FILES:
            raise ManifestError("lista de arquivos inválida")
        hashes: dict[str, str] = {}
        for f in files:
            h = f["sha256"]
            if not isinstance(h, str) or not _HEX64.match(h):
                raise ManifestError("sha256 inválido na lista")
            hashes.setdefault(h, str(f.get("path", "")))
        src = data.get("source") or {}
        commit = str(src.get("commit", "")) if isinstance(src, dict) else ""
    except ManifestError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ManifestError(f"payload malformado: {exc}") from exc

    when = now or datetime.now(timezone.utc)
    if expires <= issued:
        raise ManifestError("validade anterior à emissão")
    if when >= expires:
        raise ManifestError(f"manifesto vencido em {_iso(expires)}")
    if issued > when + timedelta(minutes=10):   # relógio errado ou data forjada
        raise ManifestError(f"manifesto emitido no futuro ({_iso(issued)})")
    return _Verified(version, issued, expires, commit, hashes)


# ---------------------------------------------------------------------------
# Uso no daemon
# ---------------------------------------------------------------------------

class OriginStore:
    """Carrega o manifesto, confere e responde "este SHA-256 é nosso?".

    - Sem ``manifest_path`` ou ``pubkey_path``: desligado, nunca casa.
    - Falha de qualquer tipo: manifesto ignorado, aviso uma vez (por motivo e
      versão do arquivo), nunca casa. Falha NUNCA vira "nossa".
    - Versão mínima: guarda em ``state_path`` a maior versão já aceita. Manifesto
      de versão menor é ignorado (rollback). Estado ilegível = manifesto
      ignorado (falha fechada); estado ausente = primeira vez.
    - Relê o arquivo quando ``mtime``/tamanho mudam e reconfere a validade a
      cada ``lookup``.
    """

    def __init__(
        self,
        manifest_path: str = "",
        pubkey_path:   str = "",
        state_path:    str = "",
        *,
        clock:      Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        on_warning: Optional[Callable[[str], None]] = None,
    ) -> None:
        self._manifest_path = manifest_path or ""
        self._pubkey_path   = pubkey_path or ""
        self._state_path    = state_path or ""
        self._clock         = clock
        self._on_warning    = on_warning
        self._active: Optional[_Verified] = None
        self._sig_key: Optional[tuple] = None    # (mtime_ns, size) já lido
        self._warned: set[tuple] = set()
        self.warnings: list[str] = []

    @property
    def enabled(self) -> bool:
        return bool(self._manifest_path and self._pubkey_path and self._state_path)

    @property
    def active_version(self) -> Optional[int]:
        self._refresh()
        return self._active.version if self._active else None

    def lookup(self, sha256: Optional[str]) -> Optional[OriginMatch]:
        if not sha256 or not self.enabled:
            return None
        self._refresh()
        act = self._active
        if act is None:
            return None
        path = act.hashes.get(sha256.strip().lower())
        if path is None:
            return None
        return OriginMatch(act.version, path)

    # -- internos -----------------------------------------------------------

    def _warn(self, reason: str, key: tuple) -> None:
        if key in self._warned:
            return
        self._warned.add(key)
        msg = f"manifesto de origem ignorado: {reason}"
        self.warnings.append(msg)
        logger.warning(msg)
        if self._on_warning is not None:
            try:
                self._on_warning(msg)
            except Exception:
                pass

    def _refresh(self) -> None:
        if not self.enabled:
            return
        # Vencimento durante a execução: derruba o manifesto ativo.
        if self._active is not None and self._clock() >= self._active.expires_at:
            self._warn(f"vencido em {_iso(self._active.expires_at)}",
                       ("expired", self._active.version))
            self._active = None
        try:
            st = os.stat(self._manifest_path)
            sig = (st.st_mtime_ns, st.st_size)
        except OSError as exc:
            if self._sig_key != ("missing",):
                self._sig_key = ("missing",)
                self._active = None
                self._warn(f"arquivo ausente ou ilegível ({exc.strerror})",
                           ("stat", exc.errno))
            return
        if sig == self._sig_key:
            return
        self._sig_key = sig
        self._active = None
        try:
            self._active = self._load(sig)
        except ManifestError as exc:
            self._warn(str(exc), ("load", sig, str(exc)))

    def _load(self, sig: tuple) -> _Verified:
        key = load_public_key(self._pubkey_path)
        try:
            with open(self._manifest_path, "rb") as fh:
                envelope = fh.read(_MAX_MANIFEST_BYTES + 1)
        except OSError as exc:
            raise ManifestError(f"arquivo ilegível ({exc.strerror})") from exc
        ver = verify_manifest(envelope, key, now=self._clock())
        floor = self._read_floor()
        if ver.version < floor:
            raise ManifestError(
                f"versão {ver.version} mais antiga que a última aceita ({floor})")
        if ver.version > floor:
            self._write_floor(ver.version)
        logger.info("manifesto de origem v%d ativo (%d hashes, vence em %s)",
                    ver.version, len(ver.hashes), _iso(ver.expires_at))
        return ver

    def _read_floor(self) -> int:
        try:
            raw = Path(self._state_path).read_text()
        except FileNotFoundError:
            return 0
        except OSError as exc:
            raise ManifestError(f"estado de versão ilegível ({exc.strerror})") from exc
        try:
            v = json.loads(raw)["min_version"]
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise ValueError
            return v
        except (ValueError, KeyError, TypeError) as exc:
            raise ManifestError("estado de versão corrompido") from exc

    def _write_floor(self, version: int) -> None:
        p = Path(self._state_path)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=p.name + ".")
            with os.fdopen(fd, "w") as fh:
                json.dump({"min_version": version, "updated": _iso(self._clock())}, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, p)
        except OSError as exc:
            # Sem gravar o piso não dá para impedir rollback: falha fechada.
            raise ManifestError(f"não consegui gravar o estado de versão ({exc.strerror})") from exc
