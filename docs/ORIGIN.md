# Origem dos alertas — manifesto assinado (EKP-ORIG-1, task #737)

Rotula o alerta de um arquivo cujo **conteúdo é idêntico** a um arquivo do nosso
código. Saída: `... [risco: alto] — origem: nossa (manifesto v3)`.

**Rotular, nunca calar.** O alerta sai igual (mesmo veredito, risco e nível;
CRITICAL continua saindo na hora) e a quarentena não muda. Só a mensagem ganha
o rótulo, e o resultado do scan ganha o campo `origin`.

## Regras

1. Casa **só por SHA-256** do conteúdo. Nome, caminho e dono não contam; 1 byte
   mudado não bate.
2. Só rotula detecção **heurística**. Hash de assinatura conhecida ou da
   blacklist nunca é rotulado.
3. O manifesto é **ignorado, com aviso no log** (`scanner`, WARNING), se: a
   assinatura é inválida, venceu, foi emitido no futuro, é de versão **menor**
   que a última aceita (o piso fica em `origin.state_path`), o arquivo está
   corrompido/grande demais, a chave pública é inválida ou o estado de versão
   está ilegível.
4. A chave **privada nunca fica na VPS**. A VPS recebe só `manifest.json` e a
   chave pública.

## Formato

`manifest.json` = `{"format":1,"payload":"<base64>","signature":"<base64>"}`. A
assinatura Ed25519 cobre os bytes do payload. O payload traz `version`,
`issued_at`, `expires_at`, `source.commit` e `files[{path, sha256}]`.

## Gerar e assinar (na máquina de quem assina, nunca na VPS)

```bash
python -m ekprotection.origin keygen --private priv.pem --public pub.pem   # 1 vez
python -m ekprotection.origin build  --repo ~/repos/ek-protection --commit <sha> \
       --version 1 --valid-days 90 --private priv.pem --out manifest.json
python -m ekprotection.origin verify --manifest manifest.json --public pub.pem
```

Os hashes vêm do **commit** (`git cat-file`), não da árvore de trabalho. Symlinks
ficam de fora. Cada manifesto novo precisa de `--version` maior que o anterior.

## Ligar no daemon

```yaml
origin:
  manifest_path: /etc/ek-protection/origin/manifest.json
  pubkey_path:   /etc/ek-protection/origin/pub.pem
  state_path:    /var/lib/ek-protection/origin-state.json   # padrão
```

Desligado enquanto `manifest_path` ou `pubkey_path` estiverem vazios (padrão).
O daemon relê o manifesto quando o arquivo muda e reconfere a validade a cada
consulta. Reinício para trocar a configuração.

## Limites conhecidos

- O rótulo diz que o **conteúdo** é nosso, não **quem** o copiou: um intruso pode
  usar um script nosso legítimo. Por isso não se cala nada.
- Não cobre arquivo gerado na hora (build, `ekp-test`): isso é o método B do
  estudo #714 (build fora de `/tmp`).
- Só o scanner (arquivo). O alerta de **processo** não é rotulado.
- Quem tem root pode trocar `manifest.json` por um manifesto antigo e apagar o
  estado de versão (estado ausente = primeira vez). O piso de versão protege
  contra troca acidental e contra quem não é root; contra root, o rótulo é só
  informativo, e por isso nunca silencia nem libera nada.

## `origem: sistema`: scripts de boot de pacote

Sem chave nem manifesto. O `update-initramfs` copia os scripts de
`/usr/share/initramfs-tools/scripts` para `/var/tmp/mkinitramfs_XXXXXX` a cada
kernel novo, e o `rm -rf /dev` do `init-bottom/udev` saía como crítico. A cópia
(ou o original) cujo conteúdo é o que o pacote instalou é gravada como
`médio`, com `origem: sistema (...)`, sem quarentena. Ao contrário do rótulo do
manifesto, **este muda o risco**.

Continua crítico: conteúdo diferente em 1 byte, outro caminho, original editado
ou plantado (não bate com o `md5sums` do dpkg), arquivo que outro usuário possa
escrever, symlink e scripts de `/etc/initramfs-tools`. Código:
`ekprotection/origin/system.py`.
