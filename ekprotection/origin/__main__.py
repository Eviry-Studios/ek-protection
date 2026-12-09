"""
Gerador/verificador de manifesto de origem (Task #737).

    python -m ekprotection.origin keygen  --private priv.pem --public pub.pem
    python -m ekprotection.origin build   --repo . --commit HEAD --version 1 \\
                                          --private priv.pem --out manifest.json
    python -m ekprotection.origin verify  --manifest manifest.json --public pub.pem

``keygen`` e ``build`` rodam na máquina de quem assina (a chave privada NUNCA
vai para a VPS, o Vault ou o chat). A VPS só recebe ``manifest.json`` e a chave
pública.
"""

from __future__ import annotations

import argparse
import os
import sys

from cryptography.hazmat.primitives import serialization

from ekprotection.origin.manifest import (
    ManifestError, build_manifest, files_of_commit, generate_keypair,
    load_public_key, public_key_pem, sign_manifest, verify_manifest,
)


def _write_new(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)   # nunca sobrescreve
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m ekprotection.origin")
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="gera par Ed25519 (rode fora da VPS)")
    k.add_argument("--private", required=True)
    k.add_argument("--public", required=True)

    b = sub.add_parser("build", help="gera e assina o manifesto de um commit")
    b.add_argument("--repo", required=True)
    b.add_argument("--commit", default="HEAD")
    b.add_argument("--version", type=int, required=True)
    b.add_argument("--valid-days", type=float, default=90)
    b.add_argument("--private", required=True)
    b.add_argument("--out", required=True)

    v = sub.add_parser("verify", help="confere assinatura e validade")
    v.add_argument("--manifest", required=True)
    v.add_argument("--public", required=True)

    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            priv, pub = generate_keypair()
            _write_new(a.private, priv.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()), 0o600)
            _write_new(a.public, public_key_pem(pub), 0o644)
            print(f"chave privada: {a.private} (0600; guarde FORA da VPS)")
            print(f"chave pública: {a.public}")
            return 0
        if a.cmd == "build":
            with open(a.private, "rb") as fh:
                priv = serialization.load_pem_private_key(fh.read(), password=None)
            full, files = files_of_commit(a.repo, a.commit)
            payload = build_manifest(files, version=a.version, valid_days=a.valid_days,
                                     repo=os.path.basename(os.path.abspath(a.repo)), commit=full)
            _write_new(a.out, sign_manifest(payload, priv), 0o644)  # type: ignore[arg-type]
            print(f"manifesto v{a.version}: {len(files)} arquivos, commit {full[:12]} -> {a.out}")
            return 0
        if a.cmd == "verify":
            with open(a.manifest, "rb") as fh:
                ver = verify_manifest(fh.read(), load_public_key(a.public))
            print(f"ok: v{ver.version}, {len(ver.hashes)} hashes, "
                  f"vence em {ver.expires_at:%Y-%m-%d}")
            return 0
    except (ManifestError, OSError, ValueError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
