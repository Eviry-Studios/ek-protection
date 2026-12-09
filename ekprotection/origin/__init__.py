"""
ekprotection.origin
===================
Manifesto assinado (Ed25519) com o SHA-256 dos arquivos do nosso código
(Task #737, EKP-ORIG-1; estudo #714, método A).

Serve para ROTULAR um alerta de arquivo cujo conteúdo é idêntico a um arquivo
nosso (``origem: nossa (manifesto vN)``). Nunca para calar alerta, nunca para
liberar quarentena.
"""

from ekprotection.origin.manifest import (
    FORMAT,
    ManifestError,
    OriginMatch,
    OriginStore,
    build_manifest,
    generate_keypair,
    load_public_key,
    sign_manifest,
    verify_manifest,
)

__all__ = [
    "FORMAT", "ManifestError", "OriginMatch", "OriginStore", "build_manifest",
    "generate_keypair", "load_public_key", "sign_manifest", "verify_manifest",
]
