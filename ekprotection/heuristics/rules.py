"""
ekprotection.heuristics.rules
================================
Definição de regras heurísticas.

Cada regra é um objeto imutável com:
  - id:          identificador único
  - name:        nome legível
  - description: o que ela detecta
  - severity:    impacto se disparar (baixo/médio/alto/crítico)
  - weight:      peso no score composto (1–10)
  - tags:        categorias (script, binary, network, privilege, obfuscation...)
  - match(ctx):  função que recebe HeuristicContext e retorna RuleMatch ou None

As regras são avaliadas pelo HeuristicEngine e combinadas num score
ponderado que resulta num RiskScore final.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from typing      import Callable, Optional


@dataclass(frozen=True)
class RuleMatch:
    """Resultado positivo de uma regra."""
    rule_id:  str
    detail:   str                  # descrição específica do que foi encontrado
    evidence: Optional[str] = None  # trecho do arquivo ou linha suspeita (truncado)


@dataclass(frozen=True)
class HeuristicRule:
    """Regra heurística imutável."""
    rule_id:     str
    name:        str
    description: str
    severity:    str                   # baixo | médio | alto | crítico
    weight:      int                   # 1–10
    tags:        tuple[str, ...]
    _match_fn:   Callable             = field(compare=False, hash=False)

    def match(self, ctx: "HeuristicContext") -> Optional[RuleMatch]:
        """Aplica a regra ao contexto. Retorna RuleMatch ou None."""
        try:
            return self._match_fn(ctx, self.rule_id)
        except Exception:
            return None


@dataclass
class HeuristicContext:
    """
    Contexto passado a cada regra durante a avaliação.

    Contém todos os dados disponíveis sobre o arquivo sendo analisado.
    Regras usam apenas o que precisam — campos opcionais podem ser None.
    """
    path:           str
    sha256:         Optional[str]   = None
    file_size:      Optional[int]   = None
    entropy:        Optional[float] = None
    is_elf:         bool            = False
    is_script:      bool            = False
    is_executable:  bool            = False
    extension:      str             = ""
    content_sample: Optional[bytes] = None   # primeiro 1 MiB do arquivo (CONTENT_SAMPLE_SIZE)
    strings:        list[str]       = field(default_factory=list)  # strings extraídas
    process_name:   Optional[str]   = None
    process_cmdline: list[str]      = field(default_factory=list)
    uid:            Optional[int]   = None
    mode:           Optional[int]   = None


# ---------------------------------------------------------------------------
# Funções de match das regras
# ---------------------------------------------------------------------------

# Padrões regex compilados uma vez (performance)
# H003: a regex antiga só pegava `base64 -d`, `base64_decode` (PHP) e `atob(`.
# Passavam batido `base64 --decode`, `b64decode` (Python, a forma mais comum
# em dropper), `base64.decodebytes`, `decode_base64` (Perl) e `decode64`
# (Ruby); e casava por substring sem word-boundary (`base64-decoder` em
# comentário, `boatob(`). Agora: flags do CLI (`-d`/`-D`/cluster/`--decode`,
# após outras flags opcionais como `-w 0`) e funções de decode com \b.
_RE_B64_DECODE   = re.compile(
    rb'\bbase64\s+(?:(?:-\S+|\d+)\s+)*?(?:-[a-z]*d[a-z]*|--decode)(?![\w-])'
    rb'|\b(?:urlsafe_|standard_)?b64decode\b'
    rb'|\bbase64\.(?:decodebytes|decodestring)\b'
    rb'|\bbase64_decode\b|\bdecode_base64\b|\b(?:strict_|urlsafe_)?decode64\b'
    rb'|\batob\(',
    re.I)
# H004: forma Python/syscall exige parênteses (`eval(`/`exec(`/`execve(`).
# Mas o builtin `eval` de shell não usa parênteses (`eval $cmd`,
# `eval "$(curl ... )"`, `` eval `payload` `` — justamente a forma mais comum
# de dropper que decodifica payload (base64/hex) numa variável e roda via
# eval dinâmico) — a regex antiga não cobria essa forma. Segunda alternativa
# cobre `eval` de shell só quando o argumento é claramente dinâmico (`$(...)`,
# `${...}`, `$VAR` ou crase), não `eval "comando literal"` estático.
# `exec` de shell foi deixado de fora de propósito: `exec "$@"`/`exec $SHELL`
# são idiomas benignos e comuns (entrypoint/wrapper scripts), causariam
# muito falso-positivo sem ganho real de detecção.
_RE_EVAL_EXEC    = re.compile(
    rb"\beval\s*\(|\bexec\s*\(|\bexecve\s*\("
    rb"|\beval\s+['\"]?(?:\$\(|\$\{|\$[A-Za-z_]|`)",
    re.I,
)
# H020: "wget"/"curl" sem word-boundary casavam por substring em qualquer
# identificador terminado nessas letras seguido de espaço — "libcurl
# bindings for python", "mycurl file.sh --download", "downloadwget
# http://..." disparavam como comando de download real, mesma classe de
# bug já vista em H006 (nc/ncat/socat) e H008 (crontab).
_RE_WGET_CURL    = re.compile(rb'\bwget\s+|\bcurl\s+|\bfetch\s+http', re.I)
# H005: antes exigia curl/wget e `| sh` em QUALQUER ponto do arquivo (sem
# relação entre eles): um `curl` de health-check + um `| sh -c` não
# relacionado disparava (falso positivo), e as formas reais de dropper
# `curl | sudo bash`, `curl | python`, `bash <(curl ...)`, `sh -c "$(curl ...)"`
# e `source <(curl ...)` passavam batido (falso negativo). Agora o downloader
# e o executor precisam estar na MESMA linha, ligados por pipe ou por
# substituição de processo/comando.
_DL = rb'(?:curl|wget|fetch)\b'
_INTERP = (rb'(?:sudo\s+(?:-\S+\s+)*)?(?:/[\w./-]*/)?'
           rb'(?:bash|sh|zsh|ash|dash|python[23]?|perl|ruby|php)\b')
# Bound de 4096 no trecho entre o downloader e o pipe (2026-10-11, mesmo padrão de H012/H015/H023): sem ele, uma linha
# longa com "curl"/"wget" repetidos e sem pipe fazia cada tentativa varrer o resto da linha -> O(n²) medido ao vivo
# (64KB 1,06s, 128KB 4,08s; 1 MiB ~268s com o arquivo inteiro). Só apareceu com anchors misturados numa linha, por isso
# a auditoria de 2026-10-06 (um anchor por vez) não pegou. Pré-requisito para subir CONTENT_SAMPLE_SIZE.
#
# Rodada 2026-10-18: o bound acima tirou o termo quadrático só quando os anchors são esparsos. Com "curl " denso (um a
# cada 5 bytes, sem pipe), cada uma das ~210 mil tentativas ainda varria até 4096 bytes: medido ao vivo 0,93s em 64KB e
# **14,6s em 1 MiB** por arquivo (linear, mas com fator 4096) — DoS do monitor em tempo real igual. Substituído por uma
# varredura única de tokens (downloader / separador / pipe): guarda o fim do downloader mais recente do comando atual e,
# em cada "|", testa o interpretador só ali. Mesma semântica da regex antiga (downloader e "| interp" no mesmo comando,
# gap <= 4096 sem \n ; &) — o downloader mais recente é sempre o melhor candidato, então não precisa tentar os outros.
_DL_PIPE_GAP      = 4096
_RE_DL_PIPE_TOKEN = re.compile(rb'(' + _DL + rb')|[\n;&]+|\|', re.I)
_RE_PIPE_INTERP   = re.compile(rb'\|\s*' + _INTERP, re.I)
_RE_DL_SUBST_EXEC = re.compile(
    rb'(?:^|[\s;&|(])(?:bash|sh|zsh|ash|dash|source|\.)\s+(?:-\w+\s+)*'
    rb'["\']?(?:<\(|\$\()\s*' + _DL, re.I | re.M)
# H020: só cobria "chmod +x" literal ou formas octais (755/700/...).
# Formas simbólicas com classe explícita ("chmod u+x", "chmod a+x",
# "chmod go+x"), com múltiplas permissões junto da execução ("chmod
# a+rx"), e com flag antes do modo ("chmod -R +x dir", "chmod -Rv u+x
# dir") — todas idiomas extremamente comuns em script de instalação —
# passavam batido. Flags curtas (-R, -v, -Rv...) agora são toleradas
# antes do modo; a forma simbólica exige "+" seguido de um bloco de
# letras rwxXst que contenha pelo menos um x/X, em qualquer ordem.
_RE_CHMOD_X      = re.compile(
    rb'chmod\s+(?:-[a-zA-Z]+\s+)*'
    rb'(?:[ugoa]*[+][rwxXst]*[xX][rwxXst]*|[x7][0-9]*|0?[0-7]*[1357])',
    re.I,
)
_RE_DEV_TCP      = re.compile(rb'/dev/tcp/', re.I)
# H006: "nc"/"ncat"/"socat" sem word-boundary casavam por substring em
# qualquer palavra terminada nessas letras — `rsync -e ssh ...` (forma
# comum de deploy/backup pra especificar shell remoto) e `rsync -e "ssh
# -p 2222" ...` disparavam via "...nc -e" (rsync termina em "nc").
# Lookbehind negativo evita casar quando "nc"/"ncat"/"socat" é sufixo de
# outra palavra.
_RE_REVERSE_SH   = re.compile(
    rb'bash\s+-i|(?<![\w.\-])nc\s+-[el]|(?<![\w.\-])ncat\s+|(?<![\w.\-])socat\s+',
    re.I)
# H007: cobria só `sudo -i/-s/-S/-u` e `su -l/-c` (com "su" sem
# word-boundary, casando por substring em qualquer palavra terminada em
# "su" — `thisu -lc` disparava). Passavam batido as formas mais comuns de
# troca pra root: `su -`, `su`/`su root` sozinho (sem -l/-c), `sudo su`
# (encadeamento comum), `doas` (alternativa ao sudo em Alpine/BSD/distros
# minimalistas) e o bit setuid via `chmod` (`chmod u+s`/`chmod 4755`,
# T1548.001 — dá privilégio elevado persistente sem precisar de sudo/su
# depois). Lookbehind negativo evita casar "su" como sufixo de palavra.
_RE_PRIVESC      = re.compile(
    rb'sudo\s+-[isSu]|'
    rb'(?<![\w.\-])su\s+-(?:[lc]\b|-login\b)|'
    rb'(?<![\w.\-])su(?:\s+(?:-(?=\s|$)|[A-Za-z_][\w.\-]*\b))?\s*(?=[;&|\n]|$)|'
    rb'pkexec\b|'
    rb'\bdoas\s|'
    rb'chmod\s+(?:-\S+\s+)*(?:[ugoa]*\+s\b|(?<!\d)[4-7][0-7]{3}(?!\d)\b)',
    re.I | re.M)
# H008: `crontab -[lu]` original só cobria listagem (-l) e troca de usuário
# (-u), deixando passar as duas formas mais comuns de instalar persistência:
# `crontab <arquivo>` (sem nenhuma flag) e `crontab -` (lendo do stdin via
# pipe, idioma clássico de dropper: `echo '* * * * * payload' | crontab -`).
# Lookbehind negativo evita casar "crontab" como sufixo de outra palavra
# (ex: "mycrontab -l"). FLAG cobre -l/-u/stdin bare; FILE cobre instalação
# a partir de caminho de arquivo (absoluto, relativo, ~ ou $HOME), com ou
# sem -u <user> antes. `-r`/`-e` ficam de fora de propósito (remoção não é
# persistência; edição interativa não é facilmente scriptável sem o truque
# de EDITOR, fora de escopo desta rodada).
_RE_CRON_FLAG    = re.compile(rb'(?<![\w.\-])crontab\s+-(?:[lu]\b|(?![\w-]))', re.I)
_RE_CRON_FILE    = re.compile(
    rb'(?<![\w.\-])crontab\s+(?:-u\s+\S+\s+)?(?:\.{0,2}/|~|\$\{?HOME\}?)\S*', re.I)
_RE_CRON_INSTALL = re.compile(rb'/etc/cron|/var/spool/cron', re.I)
# H009, rodada 2026-10-03: faltavam /etc/gshadow (hash de senha de GRUPO,
# mesma classe de segredo que /etc/shadow) e /etc/security/opasswd
# (histórico de senhas antigas em hash, usado por PAM pra impedir reuso —
# útil pra quebra offline mesmo sendo "antigo"). Achado novo, testado ao
# vivo (passavam batido antes do fix). `/etc/master.passwd` (BSD) ficou
# de fora de propósito — esta VPS é Linux, não existe esse arquivo aqui.
_RE_SHADOW_ETC   = re.compile(
    rb'/etc/shadow|/etc/passwd|/etc/sudoers|/etc/gshadow|/etc/security/opasswd',
    re.I)
# H010: acha o comando `rm` (word-boundary: `confirm`/`perform` não contam;
# `/bin/rm`, `sudo rm`, `xargs rm` contam) e captura os argumentos até o fim
# do comando. Flags e alvos são analisados em _r_rm_rf, não na regex.
_RE_RM_CMD       = re.compile(rb'(?<![\w.\-])rm\s+([^;&|\n`<>()]*)', re.I)
_RM_SYSTEM_DIRS  = frozenset({
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
    "/media", "/mnt", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys",
    "/usr", "/var",
    "/var/lib", "/var/log", "/usr/bin", "/usr/sbin", "/usr/lib",
    "/usr/local", "/usr/share",
})
_HOME_PREFIX     = r'(?:~|\$HOME|\$\{HOME\}|/home/[^/]+|/root)'
_RE_RM_HOME      = re.compile(r'^(?:~|\$HOME|\$\{HOME\}|/home/[^/]+)$')
_RE_RM_HOME_KEYS = re.compile(
    rf'^{_HOME_PREFIX}/\.(?:ssh|gnupg|bitcoin|ethereum|electrum|monero)$'
)
_RE_C2_SLEEP     = re.compile(rb'\b(?:sleep|usleep)\s+[0-9]+', re.I)
_RE_C2_NET       = re.compile(rb'\b(?:curl|wget|nc)\b', re.I)
# H018, rodada 2026-10-22: a regex antiga (`[13][base58]{25,34}` sem
# boundary nem checksum) casava qualquer corrida hex/alfanumérica que
# começasse com 1 ou 3 — build-id, hashes embutidos, tabelas de símbolos.
# Medido: 1381 de 5508 ELFs desta VPS (25%) saíam risco "alto" por H018,
# incluindo /bin/ls. Agora cada família tem boundary alfanumérico dos dois
# lados e, onde o checksum é verificável só com stdlib, ele é verificado:
# BTC legado via Base58Check (sha256d, versão 0x00/0x05) e BTC segwit via
# bech32/bech32m (BIP173/BIP350). ETH não tem checksum verificável sem
# Keccak (EIP-55 só existe em mixed-case), fica só com boundary. Monero
# (o que cryptominer real usa — xmrig) não era coberto: entra pelo formato
# estrutural (95 chars Base58, prefixo 4/8 + [0-9AB]), também sem checksum
# pelo mesmo motivo do Keccak.
_B58_ALPHABET    = b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_B58_INDEX       = {c: i for i, c in enumerate(_B58_ALPHABET)}
_RE_BTC_LEGACY   = re.compile(rb'(?<![0-9A-Za-z])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![0-9A-Za-z])')
_RE_BTC_BECH32   = re.compile(rb'(?<![0-9A-Za-z])bc1(?:[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20}){0,1}[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{39}(?![0-9A-Za-z])', re.I)
_RE_ETH_ADDR     = re.compile(rb'(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])')
_RE_XMR_ADDR     = re.compile(rb'(?<![0-9A-Za-z])[48][0-9AB][a-km-zA-HJ-NP-Z1-9]{93}(?:[a-km-zA-HJ-NP-Z1-9]{11})?(?![0-9A-Za-z])')
_BECH32_CHARSET  = b'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
_BECH32_CONSTS   = (1, 0x2bc830a3)   # bech32 (v0), bech32m (v1+)
_BECH32_POLY     = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
# XOR dos geradores por valor do topo (5 bits): 1 lookup por char em vez de
# 5 testes de bit — com candidato denso o polymod era o gargalo (1,2s/MiB).
_BECH32_GEN: list[int] = []
for _top in range(32):
    _acc = 0
    for _i, _g in enumerate(_BECH32_POLY):
        if (_top >> _i) & 1:
            _acc ^= _g
    _BECH32_GEN.append(_acc)
del _top, _acc, _i, _g
# H017, rodada 2026-10-24: o `\b` antigo casava 4 arcos no meio de OID
# (`1.3.6.1.5.5.7.3.1` → `1.3.6.1`) e de versão (`1.2.3.4.5`). Agora o
# dotted quad não pode ter ponto colado antes nem `.dígito` depois.
# 2026-10-25: octeto validado em `_is_c2_candidate_ip`, não no regex — a
# alternância por octeto + lookbehind no início tirava o `\b` como âncora e
# custava ~4x o regex antigo por MiB; `\d{1,3}` com `\b` sai mais barato que
# o original. Também fora: nome PTR reverso (`170.0.0.192.in-addr.arpa`, o
# systemd-resolved embute vários) e número de seção (`RFC 8011 section
# 4.1.6.2`, ipptool).
_RE_IP_HARDCODED = re.compile(
    rb'\b(?<!\.)(?<![Ss]ection )\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    rb'(?!\.\d|(?i:\.in-addr\.arpa))'
)
_RE_FORK_BOMB    = re.compile(rb':\(\)\s*\{|:\|\s*:&|forkbomb', re.I | re.S)
# H011, rodada 2026-10-04: a regex acima só cobre a fork bomb clássica com
# a função nomeada ":" (`:(){ :|:& };:`) — trocar o nome da função
# (`a(){ a|a& };a`, `bomb(){ bomb|bomb& };bomb`, ou a variante sem pipe
# `x(){ x & x & };x`) passa batido mesmo sendo o mesmo ataque, é só
# trivialmente renomear pra evadir a detecção de string literal. Backreference
# (\1/\2) amarra o nome capturado nos dois usos dentro do corpo e na chamada
# final, então não precisa listar nomes — qualquer função que se autoinvoca
# em pipe+background (ou duas vezes em background) e é chamada logo após
# definida bate, sem casar substring parcial de nomes diferentes (`deploy`
# vs `deploy_step1`, `a` vs `ab`) graças ao `(?!...)` no fim de cada ramo.
# Rodada 2026-10-18: sem âncora no início do nome, o motor tentava os 40
# comprimentos do grupo em CADA byte de qualquer corrida longa de
# [A-Za-z0-9_.:] — blob base64 de 1 MiB (comum em script/instalador
# legítimo) levava 2,0s e "aaaa..." 3,5s por arquivo, medido ao vivo. O
# lookbehind negativo faz o nome só começar onde começa um identificador
# (o que já era o caso de toda fork bomb real), e o custo cai pra ~linear.
_RE_FORK_BOMB_GENERIC = re.compile(
    rb'(?<![A-Za-z0-9_.:])([A-Za-z0-9_.:]{1,40})\s*\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1(?![A-Za-z0-9_.:])'
    rb'|(?<![A-Za-z0-9_.:])([A-Za-z0-9_.:]{1,40})\s*\(\)\s*\{\s*\2\s*&\s*\2\s*&\s*\}\s*;\s*\2(?![A-Za-z0-9_.:])',
    re.I,
)
# history -c/-w e HISTFILE=/dev/null/unset HIST* eram as únicas formas
# cobertas; malware/dropper real também usa `set +o history` (desliga log
# de histórico sem tocar em HISTFILE), HISTFILE= vazio ("" ou '' também
# desabilita), HISTSIZE=0/HISTFILESIZE=0 (zera antes mesmo de escrever), e
# apagar/truncar o arquivo de histórico direto (rm/shred/truncate ou um
# único `>` de overwrite — `>>` de append fica de fora, não é evasão) em
# qualquer *_history (bash/zsh/sh/python/psql/mysql/irb etc, não só bash).
_RE_HISTORY_DEL  = re.compile(
    rb'history\s+-[cw]|'
    rb'unset\s+HIST|'
    rb'set\s+\+o\s+history|'
    rb'HISTFILE\s*=\s*(/dev/null|["\x27]{2})?\s*(;|\n|$)|'
    rb'HIST(SIZE|FILESIZE)\s*=\s*0\b|'
    rb'(rm|shred|truncate)\s+[^\n;]{0,80}\w*_history\b|'
    rb'(?<!>)>(?!>)\s*[^\n;]{0,80}\w*_history\b',
    re.I,
)
# H013, rodada 2026-10-12: os dois `[^|\n]*` irrestritos abaixo (gap interno
# do ramo openssl até o "-d", e gap externo compartilhado por todos os ramos
# até o "|") são aninhados — pra cada ocorrência do anchor decoder, o motor
# tenta todo corte possível do gap interno (cada "-d" mais à frente no buffer)
# e, pra cada um, todo corte possível do gap externo (cada "|" mais à frente)
# até esgotar as combinações. Confirmado ao vivo com anchors combinados numa
# linha só (mesmo método que achou o bug do H005 em 2026-10-11, mas a
# auditoria de performance de 2026-10-06 não cobriu esta regra): **20,4s em
# 64KB**, pior que o H005 original (1,06s em 64KB) — backtracking catastrófico
# (crescimento super-linear acelerando: 512B 0,09ms → 32KB 2,47s → 64KB
# timeout >15s), não só O(n²). Com `CONTENT_SAMPLE_SIZE` em 1 MiB, um arquivo
# com "openssl"/"base64 -d" repetidos sem pipe real travaria o monitor em
# tempo real (inotify dispara `analyze()` a cada escrita) — vetor de DoS
# contra o próprio EK-Protection.
#
# Fix: bound nos dois gaps, mas **não** o mesmo valor de 4096 usado em
# H005/H009/H023 — medido ao vivo que, por serem DOIS quantificadores
# aninhados aqui (gap interno × gap externo, não só um), o custo no pior caso
# escala com o produto dos bounds, não com a soma: 4096 deu 24,9s em 1 MiB
# (pior que antes do fix!), 512 deu 0,71s, 256 deu 0,36s. 512 escolhido como
# teto generoso pra qualquer linha real de decoder+pipe+shell (exemplos reais
# nos testes abaixo têm <80 bytes de gap) mantendo o pior caso sub-segundo.
#
# Rodada 2026-10-18: o bound de 512 resolveu o caso de anchors misturados, mas
# não o de anchors DENSOS: "openssl enc -d " repetido (sem pipe) ainda custava
# ~34 cortes do gap interno × 512 do externo por ocorrência — medido ao vivo
# **22,8s em 1 MiB** ("base64 -d " denso 2,0s). O ramo decoder|shell virou uma
# varredura de tokens (separador | ou \n, decoder completo, prefixo openssl,
# "-d"): guarda o fim do decoder mais recente e do prefixo openssl mais recente
# do comando atual; "-d" até 512 bytes depois do prefixo fecha o decoder openssl;
# no "|", confere distância <= 512 e o shell logo depois. Mesma semântica
# (decoder mais recente é sempre o melhor candidato pros dois gaps), O(n).
_RE_OBFUSC_SH    = re.compile(
    rb'\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){5,}'                      # hex escapes em sequência
    rb'|(\\[0-7]{3}){6,}',                                       # octal escapes em sequência
    re.I)
_OBFUSC_GAP      = 512
_RE_OBFUSC_TOKEN = re.compile(
    rb'([|\n])'
    rb'|\b(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|rev)\b()'
    rb'|\b(openssl\s+(?:enc|base64)\s)'
    rb'|(-d)\b',
    re.I)
_RE_PIPE_SHELL   = re.compile(rb'\|\s*(\S*/)?(ba|z|da|k)?sh\b', re.I)
_RE_PTRACE_CALL  = re.compile(rb'ptrace\s*\(|PTRACE_ATTACH', re.I)
_RE_LD_PRELOAD   = re.compile(rb'LD_PRELOAD\s*=|/etc/ld\.so\.preload', re.I)
# /proc/<pid>/mem em todas as formas em que um scraper/injetor real escreve o
# PID: literal, self/thread-self, variável de shell ($PID, ${pid}, $$, $(pgrep
# x)), placeholder de format string do Python (f"{pid}", %d/%s) ou
# concatenação ('/proc/' + str(pid) + '/mem'). "mem" não pode ser prefixo de
# outra palavra (/proc/<pid>/memory_stats não é a técnica).
#
# Rodada 2026-10-20: o ramo `\$\([^)]*\)` não tinha bound nem parava em nada
# além de ")" — com "/proc/$(" repetido e nenhum ")" no arquivo, cada anchor
# varria o resto do buffer inteiro: O(n²) medido ao vivo (64KB 0,38s, 128KB
# 1,5s, 256KB 6,3s; ~100s extrapolado em 1 MiB) — mesmo vetor de DoS do
# monitor em tempo real de H005/H013. Agora `[^()]*`: o próprio anchor tem
# "(", então a varredura de cada um para no próximo anchor e o total fica
# O(n). Único caso que deixa de casar é "(" solto sem ")" dentro do $(...)
# (ex. `$(echo \( x)`) — não é como um scraper real escreve o PID.
_RE_MEMFD        = re.compile(
    rb'memfd_create|'
    rb'/proc/(?:self|thread-self|[0-9]+|\$\$|\$\{?\w+\}?|\{[^{}/\s]*\}|%[sd]|\$\([^()]*\))/mem(?!\w)|'
    rb"""/proc/['"]\s*\+[^\n]{0,80}?\+\s*['"]/mem(?!\w)""",
    re.I,
)
_RE_PACKED_UPX   = re.compile(rb'UPX!|This file is packed')
# H009, rodada 2026-10-03: `id_rsa`/`id_ed25519`/`.ssh/id_` casavam por
# substring sem olhar o que vem depois — `cat ~/.ssh/id_rsa.pub`,
# `ssh-copy-id -i ~/.ssh/id_rsa.pub` e `scp ~/.ssh/id_ed25519.pub
# deploy@host:~/.ssh/authorized_keys` disparavam como "acesso a
# credencial/wallet", mas chave PÚBLICA não é segredo — é o idioma mais
# comum de deploy/onboarding de servidor, dispararia toda hora em uso
# legítimo. Testado ao vivo: confirmado falso positivo nas 2 variantes
# (`id_rsa.pub`, `id_ed25519.pub`) e em qualquer nome dentro de `.ssh/id_*`
# (ex. `id_ecdsa.pub`, chave custom `id_github.pub`). Fix em
# `_r_sensitive_files`: olha o que vem depois do match (nome de arquivo
# completo) e pula se terminar em `.pub` — feito em Python, não regex,
# porque `[\w.-]*(?!\.pub)` sofre do mesmo problema de backtracking já
# visto antes (o quantificador recua até um corte menor que escapa da
# negação, como o lookahead quebrado documentado no H003).
# `/etc/ssh/ssh_host_*_key` (chave privada de host SSH — rouba isso e dá
# pra se passar pelo servidor/fazer MITM) entrou como achado novo (falso
# negativo, testado ao vivo, passava batido); mesma lógica de `.pub`
# evita disparar na chave pública do host (`ssh_host_rsa_key.pub`),
# arquivo rotineiramente lido/distribuído (fingerprint, known_hosts).
#
# Rodada 2026-12-02 23h (rotina #25): ladrões de carteira simulados no lab
# (texto, nunca executado) liam o diretório de carteiras do Electrum, Exodus,
# Solana (`id.json`), Monero e da extensão MetaMask, e NENHUM desses caminhos
# estava na lista — 4 de 9 amostras não geravam alerta nenhum. Entram só
# caminhos de carteira (não palavras soltas), para não multiplicar H009.
_RE_FNAME_TAIL   = re.compile(rb'[\w.-]*')
_WALLET_PATHS = (
    rb'\.electrum/|electrum/wallets|exodus\.wallet|\.config/Exodus/|'
    rb'\.config/solana/|solana/id\.json|Monero/wallets|\.bitmonero/|'
    rb'\.bitcoin/wallets|Local Extension Settings/|'
    rb'nkbihfbeogaeaoehlefnkodbefgpgknn'          # MetaMask (Chrome Web Store)
)
_STRONG_SECRETS = (
    rb'quarantine\.key|auth\.hash|wallet\.dat|id_rsa|id_ed25519|\.ssh/id_|'
    rb'/etc/ssh/ssh_host_\w+_key|UTC--|' + _WALLET_PATHS
)
_RE_SECRET_PATHS = re.compile(
    _STRONG_SECRETS + rb'|keystore|seed\s*phrase|mnemonic|private[_ ]?key',
    re.I,
)
# Segredo "forte" = caminho de arquivo concreto (não palavra solta como
# "mnemonic"/"private_key", comum em código web3 legítimo). Os canais de
# exfiltração de linguagem (requests.post, urlopen, bot do Telegram) só
# contam com segredo forte — ver `_exfil_net_other`.
_RE_STRONG_SECRET = re.compile(_STRONG_SECRETS, re.I)
# Auditoria de performance, rodada 2026-10-06: `[^\n]*` irrestrito antes da
# flag de upload é O(n) por tentativa de match — com "curl"/"wget" repetido
# muitas vezes numa única linha sem "\n" (arquivo adversarial, sem exigir
# shell válido), cada tentativa varre o resto do buffer até falhar, e o
# número de tentativas cresce com o buffer → O(n²) total. Medido ao vivo:
# 64KB→0.405s, 131KB→1.68s (~4x por 2x de tamanho, assinatura quadrática
# clássica); extrapolado pra 4MB (cap candidato a aumentar, ver rodada
# 2026-10-05) dá ~29min por arquivo — de detecção incompleta a vetor de DoS
# contra o próprio monitoramento em tempo real. Das ~19 regras de conteúdo
# auditadas nesta rodada (H003–H020, H023), só esta teve esse padrão
# (confirmado por medição, não só por formato de regex — outras com
# `[^\n]*`/`[^|\n]*` irrestrito, ex. H005/H013, escalaram linear na prática).
# Fix: bound explícito (4096 bytes, generoso pra linha de comando real),
# mesmo padrão já usado em H012/H015 — limita o custo por tentativa a uma
# constante, eliminando o termo quadrático independente do tamanho do buffer.
#
# Rodada 2026-10-18: igual a H005 — o bound só resolve anchors esparsos. Com
# "curl " denso (sem flag nenhuma), cada tentativa ainda percorria 4096 bytes
# e voltava: medido ao vivo **9,1s em 1 MiB** ("wget " 1,3s). Agora é uma
# varredura de tokens (curl / wget / flag / \n) que guarda o fim do curl e do
# wget mais recentes da linha e compara a distância quando aparece a flag —
# mesma semântica (flag até 4096 bytes depois de `curl\s+`/`wget\s+`, mesma
# linha), O(n).
_EXFIL_GAP         = 4096
_RE_EXFIL_TOKEN    = re.compile(
    rb'(curl\s+)|(wget\s+)|(-d\s|--data|-F\s|--upload-file|-T\s)|(--post-data)|\n',
    re.I,
)


def _exfil_net(buf: bytes) -> bool:
    # Rodada 2026-10-19: a versão de 18/10 zerava curl/wget só no token "\n"
    # isolado — mas "-d\s"/"-F\s"/"-T\s" (e "curl\s+"/"wget\s+") podem
    # CONSUMIR o \n, que aí nunca vira token e a linha nunca era fechada:
    # "wget a -F\n--post-data" disparava (a regex antiga não). Achado por fuzz
    # diferencial contra a regex antiga. Agora guarda a posição do último \n
    # visto dentro de QUALQUER token e exige o downloader depois dele.
    curl_end = wget_end = last_nl = -1
    for m in _RE_EXFIL_TOKEN.finditer(buf):
        if m.group(1) is not None:
            curl_end = m.end()
        elif m.group(2) is not None:
            wget_end = m.end()
        elif m.group(3) is not None:
            if curl_end > last_nl and m.start() - curl_end <= _EXFIL_GAP:
                return True
        elif m.group(4) is not None:
            if wget_end > last_nl and m.start() - wget_end <= _EXFIL_GAP:
                return True
        nl = m.group().rfind(b'\n')
        if nl >= 0:
            last_nl = m.start() + nl
    return False


# Rodada 2026-12-02 23h (rotina #25): `_exfil_net` só conhece upload por
# curl/wget. No lab passaram sem H023: `tar … wallets | nc host 4444`,
# `scp -r …/exodus.wallet x@host:`, `requests.post(…)` lendo `solana/id.json`
# e `urlopen(webhook do Discord, data=wallet.dat)`. Mesma técnica O(n) de
# tokens (nenhum quantificador ilimitado; [ \t] não engole \n, então só o
# token \n fecha a linha). Devolve (shell, código):
#   shell  = pipe/redirect para nc|ncat|netcat|socat, scp/rsync/sftp para
#            user@host:, /dev/tcp|udp — vale com qualquer segredo de H023;
#   código = requests/httpx.post|put|patch, urlopen/Request(… data=…),
#            bot do Telegram, webhook do Discord — só com segredo forte
#            (caminho concreto), porque código web3 legítimo cita
#            "mnemonic"/"private_key" e faz POST o tempo todo.
_RE_EXFIL_OTHER = re.compile(
    rb'(\|[ \t]{0,8}(?:nc|ncat|netcat|socat)\b)'                     # 1
    rb'|(\b(?:nc|ncat|netcat)[ \t])'                                  # 2
    rb'|([ \t]<[ \t]{0,4}[^\s<])'                                     # 3
    rb'|(\b(?:scp|rsync|sftp)[ \t])'                                  # 4
    rb'|([\w.-]@[\w.-]{1,253}:)'                                      # 5
    rb'|(/dev/(?:tcp|udp)/)'                                          # 6
    rb'|(\b(?:requests|httpx)\.(?:post|put|patch)[ \t]*\()'           # 7
    rb'|(\b(?:urlopen|Request)[ \t]*\()'                              # 8
    rb'|(\bdata[ \t]*=)'                                              # 9
    rb'|(api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/)'  # 10
    rb'|\n',
)


# Com scp/rsync como canal (rodada 2026-12-02 23h), dois idiomas de deploy
# legítimos virariam CRÍTICO: copiar a chave PÚBLICA (`scp ~/.ssh/id_rsa.pub
# u@h:`) e usar a chave como identidade (`rsync -e "ssh -i ~/.ssh/id_ed25519"
# ./dist u@h:/srv`). Nos dois o segredo não sai do disco. O segredo de H023
# passa a ignorar `.pub` (mesma regra de H009) e ocorrência logo depois de
# `-i`/`IdentityFile` (olhar 64 bytes para trás na mesma linha, sem regex:
# custo constante por ocorrência).
def _after_identity_flag(buf: bytes, start: int) -> bool:
    back = buf[max(0, start - 64):start]
    back = back[back.rfind(b'\n') + 1:]
    cut = max(back.rfind(c) for c in (b' ', b'\t', b'=', b'"', b"'"))
    head = back[:cut + 1].rstrip(b' \t"\'=')
    if head.lower().endswith(b'identityfile'):
        return True
    return head.endswith(b'-i') and (len(head) == 2 or head[-3:-2] in (b' ', b'\t', b'"', b"'"))


def _exfil_secret(buf: bytes, rx: "re.Pattern[bytes]") -> "Optional[re.Match[bytes]]":
    run_end, run_is_pub = -1, False
    for m in rx.finditer(buf):
        if m.end() >= run_end:
            run_end = _RE_FNAME_TAIL.match(buf, m.end()).end()
            run_is_pub = buf[max(m.end(), run_end - 4):run_end].lower() == b'.pub'
        if run_is_pub and run_end - m.end() >= 4:
            continue
        if _after_identity_flag(buf, m.start()):
            continue
        return m
    return None


def _exfil_net_other(buf: bytes) -> tuple[bool, bool]:
    shell = code = False
    nc_line = rcp_line = py_line = -1
    line = 0
    for m in _RE_EXFIL_OTHER.finditer(buf):
        g = m.lastindex
        if g is None:                       # \n
            line += 1
            continue
        if g in (1, 6):
            shell = True
        elif g == 2:
            nc_line = line
        elif g == 3:
            shell = shell or nc_line == line
        elif g == 4:
            rcp_line = line
        elif g == 5:
            shell = shell or rcp_line == line
        elif g in (7, 10):
            code = True
        elif g == 8:
            py_line = line
        elif g == 9:
            code = code or py_line == line
        if shell and code:
            break
    return shell, code


# Rodada 2026-12-22 (rotina #25): senhas e cookies guardados pelo navegador não
# estavam na lista (0 de 20 amostras de envio geravam alerta). No Linux o
# `Login Data` do Chrome/Chromium/Brave/Edge é um SQLite cuja chave, sem
# chaveiro do sistema, é fixa e pública: quem leva o arquivo lê as senhas. No
# Firefox, `logins.json` + `key4.db` bastam quando não há senha mestra; os
# cookies (`Cookies`, `cookies.sqlite`) sequestram sessão sem senha nem 2FA.
# `Cookies`/`Web Data` só contam dentro da pasta de um navegador (o nome sozinho
# é comum). `Login Data` aceita aspas depois (`"…/Login Data"`) e `Login\ Data`.
_BROWSER_FILE = (
    rb'(?:(?:google-chrome|chromium|BraveSoftware/Brave-Browser|microsoft-edge'
    rb'|opera|vivaldi)(?:-(?:beta|unstable|dev|developer|snapshot))?'
    rb'(?:/(?:Default|Profile[ \\]{1,2}\d{1,3}|Guest[ \\]{1,2}Profile'
    rb'|System[ \\]{1,2}Profile))?/'
    # Rodada 2026-12-29: desde o Chrome 96 os cookies ficam em `Network/Cookies`
    # (o `Default/Cookies` de 22/12 é o caminho antigo)
    rb'(?:Login(?: |\\ )Data(?: For Account)?|(?:Network/)?Cookies|Web(?: |\\ )Data'
    rb'|Local(?: |\\ )State)'
    rb'(?:-journal)?["\']?(?![\w.-])'
    # Firefox e derivados (o XDG `~/.config/mozilla` vale desde o Firefox 147)
    rb'|\.(?:mozilla|config/mozilla|librewolf|waterfox|thunderbird)/(?:firefox/)?[\w. -]{1,64}/'
    rb'(?:logins\.json|key[34]\.db|cookies\.sqlite)(?![\w.-])'
    rb'|(?<![\w.-])(?:logins\.json|key4\.db)(?![\w.-]))'
)
# a pasta de perfil inteira (`~/.mozilla`, `~/.config/google-chrome`)
# Rodada 2026-12-29: Opera, Vivaldi, as variantes -beta/-unstable, Flatpak, Snap,
# `~/.config/mozilla` (XDG), LibreWolf, Waterfox e Thunderbird entram também.
_BROWSER_DIR_NAMES = (
    rb'(?:\.(?:mozilla(?:/firefox)?|config/mozilla(?:/firefox)?|librewolf|waterfox|thunderbird'
    rb'|config/(?:google-chrome(?:-(?:beta|unstable))?|chromium'
    rb'|microsoft-edge(?:-(?:beta|dev))?|opera(?:-(?:beta|developer))?'
    rb'|vivaldi(?:-snapshot)?|BraveSoftware(?:/Brave-Browser)?)'
    rb'|var/app/(?:org\.mozilla\.(?:firefox|Thunderbird)|com\.google\.Chrome'
    rb'|org\.chromium\.Chromium|com\.brave\.Browser|com\.microsoft\.Edge'
    rb'|com\.opera\.Opera|com\.vivaldi\.Vivaldi|io\.gitlab\.librewolf-community'
    rb'|net\.waterfox\.waterfox)'
    rb')|snap/(?:chromium|firefox|brave|opera)/common'
    rb'(?:/(?:chromium|opera|BraveSoftware(?:/Brave-Browser)?))?)'
)
_BROWSER_DIR = (
    rb'(?:(?<=[ \t"\'=/])' + _BROWSER_DIR_NAMES + rb'(?:/\*?)?(?![\w./*-]))'
)


# Rodada 2026-12-09 (rotina #25): H023 só conhecia carteira e chave SSH. No lab,
# 16 de 17 envios de credencial de SERVIDOR (`.env`, `.aws/credentials`,
# `.pgpass`, token do gh, `/proc/*/environ`, chave TLS…) não geravam alerta
# nenhum, e `curl -F f=@/etc/shadow` ficava em "alto" (H009). Esses nomes
# aparecem em todo script legítimo (`source .env` e depois `curl -d`), então a
# lista de carteira (segredo em qualquer ponto + upload em qualquer ponto) não
# serve: aqui o PRÓPRIO arquivo precisa ser o que sai, na mesma linha.
# `.env.example` & cia, `process.env` e `.env/bin/…` (venv) não casam.
_RE_SERVER_CRED = re.compile(
    rb'(?<!\w)\.env(?:\.(?:local|prod|production|staging|live))?(?![\w./-])'
    rb'|\.aws/credentials|\.git-credentials|\.pgpass\b|\.netrc\b|\.npmrc\b'
    rb'|\.config/gh/hosts\.yml|\.config/ek\b|\.config/rclone/rclone\.conf'
    rb'|\.docker/config\.json|\.kube/config\b'
    rb'|\.cloudflared/[\w.-]{0,80}\.(?:json|pem)'
    rb'|/etc/letsencrypt/(?:live|archive)/[\w.*/-]{0,120}?privkey\d{0,3}\.pem'
    rb'|/etc/g?shadow\b'
    rb'|/proc/(?:\*|\d{1,10}|self|\$\{?\w{1,32}\}?)/environ\b'
    rb'|\.(?:bash|zsh)_history\b'
    # a pasta inteira (`~/.ssh`, `.aws/*`), não um arquivo dentro dela
    rb'|(?:(?<=[ \t"\'=/])\.(?:ssh|aws|gnupg)|(?<![\w.-])/etc/letsencrypt)'
    rb'(?:/\*?)?(?![\w./*-])'
    # Rodada 2026-12-22: senhas e cookies guardados pelo navegador (ver _BROWSER_*)
    rb'|' + _BROWSER_FILE
    + rb'|' + _BROWSER_DIR,
    re.I,
)
# Sem nenhum destes no arquivo não há por onde sair (atalho barato).
_RE_CRED_SENDER = re.compile(
    rb'\b(?:curl|wget|nc|ncat|netcat|socat|scp|rsync|sftp|requests|httpx|urlopen)\b'
    rb'|/dev/(?:tcp|udp)/'
    # Rodada 2027-01-02: e-mail, nuvem (rclone, aws s3, gsutil, s3cmd), TLS, socket
    rb'|\b(?:mail|mailx|s-nail|sendmail|msmtp|ssmtp|mutt|mpack|rclone|gsutil|s3cmd|s_client|sendall)\b'
    rb'|\baws[ \t]+s3',
)
_CRED_WINDOW = 256  # bytes olhados antes/depois, na mesma linha: custo constante
_RE_CRED_EXCLUDED  = re.compile(rb'(?:--exclude(?:-from)?|-x)[ \t=]{1,4}["\']?[^\s"\']*$')
_RE_CRED_FILE_ARG  = re.compile(
    rb'(?:(?:^|[ \t="\'])@["\']?'
    rb'|--data-urlencode[ \t=]{1,4}["\']?[\w.-]{0,40}@["\']?'
    rb'|(?:^|[ \t])(?:-[a-zA-Z]{0,6}T|--upload-file|--post-file|--body-file)[ \t=]{0,4}["\']?)'
    rb'[^\s"\'@:=<>|;&]*$'
)
_RE_CRED_STDIN_ARG = re.compile(rb'(?:^|[ \t])<[ \t]{0,4}["\']?[^\s"\'<>|;&]*$')
_RE_CRED_HTTP      = re.compile(rb'\b(?:curl|wget)\b')
_RE_CRED_NETCAT    = re.compile(
    rb'\b(?:nc|ncat|netcat|socat|mail|mailx|s-nail|sendmail|msmtp|ssmtp|mutt)\b'
    rb'|\bopenssl[ \t]+s_client\b'
)
# anexo por e-mail: `mutt -a X`, `mailx -A X`, `mpack -s x X`
_RE_CRED_MAIL_ATTACH = re.compile(rb'(?:^|[ \t])-[aA][ \t]{1,4}["\']?[^\s"\']*$')
_RE_CRED_MAIL_CMD    = re.compile(rb'\b(?:mutt|mailx|s-nail|mail|mpack)\b')
# `cat X | mail -s x a@b`
_RE_CRED_PIPE_MAIL = re.compile(rb'\|[ \t]{0,8}(?:mail|mailx|s-nail|sendmail|msmtp|ssmtp|mutt)\b')
# cópia para a nuvem: `rclone copy X remote:`, `aws s3 cp X s3://`, `gsutil cp X gs://`
_RE_CRED_CLOUD = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?'
    rb'(?:rclone[ \t]{1,4}(?:-[\w=.-]{1,40}[ \t]{1,4}){0,4}(?:copy|copyto|sync|move|moveto)'
    rb'|aws[ \t]{1,4}s3(?:api)?[ \t]{1,4}(?:cp|mv|sync|put-object)'
    rb'|gsutil[ \t]{1,4}(?:-[\w=.-]{1,40}[ \t]{1,4}){0,3}(?:cp|mv|rsync)'
    rb'|s3cmd[ \t]{1,4}(?:-[\w=.-]{1,40}[ \t]{1,4}){0,3}(?:put|sync)'
    rb'|mc[ \t]{1,4}(?:cp|mirror))'
    rb'[ \t]{1,4}(?:-[\w=.-]{1,40}[ \t]{1,4}){0,6}["\']?[^\s"\';|&<>]{0,128}$'
)
_RE_CRED_CLOUD_DEST = re.compile(
    rb'^["\']?[ \t]{1,4}["\']?(?:(?:s3|gs|az|b2|swift)://\w|[A-Za-z][\w.-]{0,39}:(?!//)[\w./-]{0,128}(?:[ \t]|$))'
)
# `curl -d "$(< X)"`
_RE_CRED_LT_SUBST = re.compile(rb'^[ \t]*<[ \t]{0,4}["\']?[^\s"\';|&<>]*$')
# `curl "https://h/u?d=$(base64 X)"`
_RE_CRED_URL_SUBST = re.compile(rb'[?&][\w.-]{1,40}=["\']?(?:\$\(|`)$')
# comando que despeja o conteúdo do arquivo (o início do trecho do pipeline)
_RE_CRED_READER    = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?'
    rb'(?:(cat|tac|base64|base32|xxd|od|gzip|bzip2|xz|tar|zip|openssl|dd)'
    rb'|grep|strings|head|tail|sed|awk|sort|sqlite3)[ \t]'
)
_RE_CRED_PIPE_OUT  = re.compile(
    rb'\|[ \t]{0,8}(?:nc|ncat|netcat|socat)\b'
    rb'|>[ \t]{0,4}/dev/(?:tcp|udp)/'
    rb'|\|[ \t]{0,8}curl\b[^|;&\n]{0,200}?(?:@-|(?:-T|--upload-file)[ \t]{0,4}[-.](?![\w/]))'
    rb'|\|[ \t]{0,8}wget\b[^|;&\n]{0,200}?--(?:post|body)-file[ \t=]-'
)
_RE_CRED_DATA_SUBST = re.compile(
    rb'(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|--post-data)'
    rb'[ \t=]{0,4}["\']?(?:[\w.-]{1,40}=)?(?:\$\(|`)$'
)
_RE_CRED_PY_SEND   = re.compile(
    rb'\b(?:requests|httpx)\.(?:post|put|patch)[ \t]*\('
    rb'|\burllib\.request\.(?:urlopen|Request)[ \t]*\('
    rb'|\.send(?:all)?[ \t]*\('
)
_RE_CRED_PY_OPEN   = re.compile(rb'\bopen[ \t]*\([^()\n]{0,120}$')
_RE_CRED_REMOTE    = re.compile(rb'[ \t]["\']?[\w.-]{1,64}@[\w.-]{1,253}:')
# pasta de perfil de navegador inteira (`~/.mozilla`, `~/.config/google-chrome`):
# copiar para outro host por scp/rsync é backup/migração de perfil, como o
# letsencrypt inteiro; só HTTP/netcat contam (os arquivos de senha contam sempre)
_RE_BROWSER_DIR_ONLY = re.compile(_BROWSER_DIR_NAMES + rb'(?:/\*?)?', re.I)
_RE_BROWSER_FILE_ONLY = re.compile(_BROWSER_FILE, re.I)
_RE_CRED_COPY      = re.compile(rb'^[ \t]*(?:sudo[ \t]+)?(?:scp|rsync|sftp)[ \t]')


# As regexes "termina em …" olham só o fim do trecho, e cada uma só roda se o
# byte que ela exige estiver lá: um arquivo de 1 MiB só com ".env " repetido
# custava 6 s com todas elas rodando em toda ocorrência.
_CRED_ARG_SPAN = 96


def _cred_is_sent(buf: bytes, m: "re.Match[bytes]") -> bool:
    head = buf[max(0, m.start() - _CRED_WINDOW):m.start()]
    head = head[head.rfind(b'\n') + 1:]
    tail = buf[m.end():m.end() + _CRED_WINDOW].split(b'\n', 1)[0]
    return _cred_leaves(head, m.group(), tail) and not (
        b'-' in head and _RE_CRED_EXCLUDED.search(head[-_CRED_ARG_SPAN:]))


def _cred_leaves(head: bytes, cred: bytes, tail: bytes, copy: bool = True) -> bool:
    end = head[-_CRED_ARG_SPAN:]
    http = b'curl' in head or b'wget' in head
    # 1. arquivo como argumento de envio: curl -F f=@X, -T X, wget --post-file=X
    if (http and (b'@' in end or b'-' in end)
            and _RE_CRED_FILE_ARG.search(end) and _RE_CRED_HTTP.search(head)):
        return True
    # 1b. mutt -a X / mailx -A X
    if (b'-' in end and _RE_CRED_MAIL_ATTACH.search(end)
            and _RE_CRED_MAIL_CMD.search(head)):
        return True
    # 2. nc host porta < X  (também mail/sendmail/mutt e openssl s_client)
    if b'<' in end and _RE_CRED_STDIN_ARG.search(end) and _RE_CRED_NETCAT.search(head):
        return True
    # 3. requests.post(..., files={'f': open('X')})
    if b'open' in end and _RE_CRED_PY_OPEN.search(end) and _RE_CRED_PY_SEND.search(head):
        return True
    cut = max(head.rfind(b';'), head.rfind(b'&'), head.rfind(b'|'),
              head.rfind(b'('), head.rfind(b'`'))
    segment = head[cut + 1:]
    # 4. scp/rsync X user@host:  — `.env` fica de fora: copiar o .env para o
    #    próprio servidor é deploy comum. O mesmo para /etc/letsencrypt inteiro
    #    (backup/migração de certificados). `copy=False`: arquivo compactado.
    if (copy and b'@' in tail and not cred.lower().startswith(b'.env')
            and cred.lower().rstrip(b'/*') != b'/etc/letsencrypt'
            and not _RE_BROWSER_DIR_ONLY.fullmatch(cred)
            and _RE_CRED_COPY.match(segment) and _RE_CRED_REMOTE.search(tail)):
        return True
    # 4b. rclone/aws s3/gsutil X destino-na-nuvem: mesmas exceções do scp
    if (copy and not cred.lower().startswith(b'.env')
            and cred.lower().rstrip(b'/*') != b'/etc/letsencrypt'
            and not _RE_BROWSER_DIR_ONLY.fullmatch(cred)
            and _RE_CRED_CLOUD.match(segment) and _RE_CRED_CLOUD_DEST.match(tail)):
        return True
    # 6b. curl -d "$(< X)"
    if (http and _RE_CRED_LT_SUBST.match(segment)
            and (_RE_CRED_DATA_SUBST.search(head[:cut + 1][-_CRED_ARG_SPAN:])
                 or _RE_CRED_URL_SUBST.search(head[:cut + 1][-_CRED_ARG_SPAN:]))
            and _RE_CRED_HTTP.search(head[:cut + 1])):
        return True
    reader = _RE_CRED_READER.match(segment)
    if not reader:
        return False
    # 5. cat X | nc …  /  cat X | curl -d @-  /  cat X | mail
    if b'|' in tail or b'>' in tail:
        pipeline = tail.split(b';', 1)[0].split(b'&&', 1)[0].split(b'||', 1)[0]
        if _RE_CRED_PIPE_OUT.search(pipeline) or _RE_CRED_PIPE_MAIL.search(pipeline):
            return True
    # 6. curl -d "$(cat X)" — só leitor do arquivo inteiro: `$(grep TOKEN .env)`
    #    é como script legítimo pega o próprio token para autenticar.
    if not (http and reader.group(1)):
        return False
    before = head[:cut + 1]
    return bool((_RE_CRED_DATA_SUBST.search(before[-_CRED_ARG_SPAN:])
                 or _RE_CRED_URL_SUBST.search(before[-_CRED_ARG_SPAN:]))
                and _RE_CRED_HTTP.search(before))


# Rodada 2026-12-14 (rotina #25): `tar czf /tmp/a.tgz ~/.ssh` numa linha e
# `curl -F f=@/tmp/a.tgz` em outra não geravam alerta. O nome do pacote passa a
# valer como a própria credencial, só para HTTP/netcat: compactar e mandar por
# scp/rsync é o idioma do backup legítimo. Tetos de nomes e de ocorrências para
# o custo não crescer com o arquivo.
_RE_CRED_ARCHIVE = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?'
    rb'(?:tar[ \t]{1,4}(?:-[\w=.-]{1,40}[ \t]{1,4}){0,6}?'
    rb'(?:-?[a-zA-Z]{0,12}f[ \t]{1,4}|--file[ \t=])'
    rb'|zip[ \t]{1,4}(?:-\w{1,10}[ \t]{1,4}){0,6})'
    rb'["\']?([^\s"\';|&<>]{2,128})'
)
# extrair (`tar xzf p.tgz -C ~/.ssh`) não empacota nada: só conta criação
_RE_CRED_TAR_CREATE = re.compile(
    rb'\btar[ \t]+(?:[a-zA-Z]*c[a-zA-Z]*[ \t]'
    rb'|(?:[^\s;|&]+[ \t]+){0,6}?(?:-[a-zA-Z]*c[a-zA-Z]*|--create)(?![\w-]))'
)
_MAX_ARCHIVES      = 8
_MAX_ARCHIVE_USES  = 16
_RE_NAME_CONTINUES = re.compile(rb'[\w./-]')

# `env | curl -d @-` / `printenv | nc`: manda todas as variáveis (chaves de API).
# Depois de aspas ou `(` exige espaço antes do `|`: `grep -E "env|x"` não é comando.
_ENV_CMD = rb'(?:sudo[ \t]{1,4})?(?:/(?:usr/)?bin/)?(?:printenv|env)'
_RE_CRED_ENVDUMP = re.compile(
    rb'(?:(?:^|[;&])[ \t]{0,16}' + _ENV_CMD + rb'[ \t]{0,4}'
    rb'|["\'`(][ \t]{0,4}' + _ENV_CMD + rb'[ \t]{1,4})(?=\|(?!\|))',
    re.M,
)


def _line_around(buf: bytes, start: int, end: int) -> tuple[bytes, bytes]:
    head = buf[max(0, start - _CRED_WINDOW):start]
    head = head[head.rfind(b'\n') + 1:]
    return head, buf[end:end + _CRED_WINDOW].split(b'\n', 1)[0]


# Rodada 2026-12-31 (rotina #25): `cp "…/Login Data" /tmp/x.db` numa linha e
# `curl -F f=@/tmp/x.db` em outra não geravam alerta (item "ainda passa" de
# 22/12). A cópia local (`cp`, `install`, `rsync` sem `user@host:`,
# `sqlite3 … ".backup X"`) vale como o pacote: o destino passa a ser a
# credencial, só para HTTP/netcat. A credencial precisa ser a ORIGEM (único
# argumento antes dela); `cp .env.example .env` não casa.
_RE_CRED_COPY_HEAD = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?(?:cp|install|rsync)[ \t]{1,4}'
    rb'(?:-[\w=.-]{1,40}[ \t]{1,4}(?:\d{3,4}[ \t]{1,4})?){0,6}["\']?[^\s"\';|&<>]{0,128}$'
)
_RE_CRED_COPY_DEST = re.compile(
    rb'^["\']?[ \t]{1,4}(?:-[\w=.-]{1,40}[ \t]{1,4}){0,3}["\']?([^\s"\';|&<>@:]{4,128})(?=["\']?(?:[ \t]|$))'
)
_RE_CRED_SQLITE_HEAD = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?sqlite3[ \t]{1,4}(?:-[\w-]{1,20}[ \t]{1,4}){0,3}["\']?[^\s"\';|&<>]{0,128}$'
)
_RE_CRED_SQLITE_DEST = re.compile(
    rb'^["\']?[ \t]{1,4}["\']?\.(?:backup|clone|save)[ \t]{1,4}(?:main[ \t]{1,4})?'
    rb'["\']?([^\s"\';|&<>@:]{4,128})'
)


def _copy_name(head: bytes, cred: bytes, tail: bytes) -> Optional[bytes]:
    cut = max(head.rfind(b';'), head.rfind(b'&'), head.rfind(b'|'))
    segment = head[cut + 1:]
    found = None
    if _RE_CRED_COPY_HEAD.match(segment):
        found = _RE_CRED_COPY_DEST.match(tail)
    elif _RE_CRED_SQLITE_HEAD.match(segment):
        found = _RE_CRED_SQLITE_DEST.match(tail)
    if not found:
        return None
    name = found.group(1)
    if name.endswith(b'/'):
        # pasta de destino: o arquivo copiado ganha o nome que tinha (só arquivo de navegador)
        leaf = cred.rstrip(b'"\'').rsplit(b'/', 1)[-1]
        name = name + leaf if _RE_BROWSER_FILE_ONLY.fullmatch(cred) else name.rstrip(b'/')
    return name if len(name) >= 4 else None


def _archive_name(head: bytes, cred: bytes, tail: bytes) -> Optional[bytes]:
    cut = max(head.rfind(b';'), head.rfind(b'&'), head.rfind(b'|'))
    command = head[cut + 1:] + cred + tail
    found = _RE_CRED_ARCHIVE.match(command)
    if not found or (b'zip' not in command[:found.start(1)]
                     and not _RE_CRED_TAR_CREATE.search(command)):
        return None
    return found.group(1)


def _archive_is_sent(buf: bytes, name: bytes, pos: int) -> bool:
    for _ in range(_MAX_ARCHIVE_USES):
        pos = buf.find(name, pos)
        if pos < 0:
            return False
        end = pos + len(name)
        if not _RE_NAME_CONTINUES.match(buf, end):
            head, tail = _line_around(buf, pos, end)
            if _cred_leaves(head, name, tail, copy=False):
                return True
        pos = end
    return False


def _exfil_server_cred(buf: bytes) -> "Optional[re.Match[bytes]]":
    if not _RE_CRED_SENDER.search(buf):
        return None
    archives: set[bytes] = set()
    for m in _RE_SERVER_CRED.finditer(buf):
        if _cred_is_sent(buf, m):
            return m
        if len(archives) >= _MAX_ARCHIVES:
            continue
        head, tail = _line_around(buf, m.start(), m.end())
        if (b'tar' not in head and b'zip' not in head and b'cp' not in head
                and b'install' not in head and b'rsync' not in head
                and b'sqlite3' not in head):
            continue
        name = (_archive_name(head, m.group(), tail)
                or _copy_name(head, m.group(), tail))
        if (name and name not in archives
                and not _RE_CRED_EXCLUDED.search(head[-_CRED_ARG_SPAN:])):
            archives.add(name)
            if _archive_is_sent(buf, name, m.end()):
                return m
    for m in _RE_CRED_ENVDUMP.finditer(buf):
        tail = buf[m.end():m.end() + _CRED_WINDOW].split(b'\n', 1)[0]
        pipeline = tail.split(b';', 1)[0].split(b'&&', 1)[0].split(b'||', 1)[0]
        if _RE_CRED_PIPE_OUT.search(pipeline):
            return m
    return None


# Rodada 2026-12-17 (rotina #25): dois envios que a lista "ainda passa" de 14/12
# apontava. (1) Dump de banco (`pg_dumpall`, `pg_dump`, `mysqldump`) que sai
# pela rede num pipe: leva senhas, hashes e dados de uma vez. (2) Credencial
# temporária da nuvem lida nos metadados (`169.254.169.254`, GCP, Azure) e
# enviada para fora. Só vale a MESMA linha, com o comando no início do trecho
# (depois de `;`, `&`, `|`, `(`, `sudo`, `VAR=x`); dump para arquivo, S3 ou
# `ssh` não casam. Ficam de fora: ler numa linha e enviar em outra.
_RE_DUMP_SOURCE = re.compile(
    rb'(?<![\w-])(?:pg_dump(?:all)?|mysqldump)(?![\w-])'
    rb'|169\.254\.169\.254/latest/(?:meta-data/iam/security-credentials|api/token)'
    rb'|169\.254\.169\.254/metadata/identity/oauth2/token'
    rb'|metadata\.google\.internal/computeMetadata/v1/instance/service-accounts/[\w@.-]{1,64}/token',
    re.I,
)
_RE_DUMP_HEAD = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+(?:\w+[ \t]+)?)*)?(?:[A-Za-z_]\w*=\S*[ \t]+)*(?:/[\w./-]*/)?$'
)
_RE_META_HEAD = re.compile(
    rb'^[ \t]*(?:sudo[ \t]+)?(?:/[\w./-]*/)?(?:curl|wget)\b[^|;&\n]{0,300}$', re.I
)


def _exfil_dump_pipe(buf: bytes) -> "Optional[re.Match[bytes]]":
    if not _RE_CRED_SENDER.search(buf):
        return None
    for m in _RE_DUMP_SOURCE.finditer(buf):
        head = buf[max(0, m.start() - _CRED_WINDOW):m.start()]
        head = head[head.rfind(b'\n') + 1:]
        cut = max(head.rfind(b';'), head.rfind(b'&'), head.rfind(b'|'),
                  head.rfind(b'('), head.rfind(b'`'))
        segment = head[cut + 1:]
        is_dump = b'/' not in m.group()  # só os dumps não têm '/' no trecho
        if not (_RE_DUMP_HEAD if is_dump else _RE_META_HEAD).match(segment):
            continue
        tail = buf[m.end():m.end() + 512].split(b'\n', 1)[0]
        if b'|' not in tail and b'>' not in tail:
            continue
        pipeline = tail.split(b';', 1)[0].split(b'&&', 1)[0].split(b'||', 1)[0]
        if _RE_CRED_PIPE_OUT.search(pipeline):
            return m
    return None


def _r_high_entropy(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Alta entropia em executável (> 7.2) → possible packed/cifrado."""
    if ctx.entropy is None or not (ctx.is_elf or ctx.is_executable):
        return None
    if ctx.entropy > 7.2:
        return RuleMatch(rid, f"entropia {ctx.entropy:.3f} > 7.2 em executável")
    return None


_SUSPICIOUS_EXEC_DIR_SEQS = (("tmp",), ("dev", "shm"), ("var", "tmp"), ("run", "user"))


def _r_exec_in_tmp(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Arquivo executável em /tmp, /dev/shm, /var/tmp ou /run/user, em qualquer profundidade."""
    if not (ctx.is_executable or ctx.is_elf or ctx.is_script):
        return None
    components = [c for c in ctx.path.split("/") if c]
    for seq in _SUSPICIOUS_EXEC_DIR_SEQS:
        n = len(seq)
        for i in range(len(components) - n + 1):
            if tuple(components[i:i + n]) == seq:
                return RuleMatch(rid, f"executável em diretório suspeito: /{'/'.join(seq)}")
    return None


def _r_base64_decode(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Decodificação base64 seguida de execução em script."""
    if not ctx.content_sample:
        return None
    if not (ctx.is_script or ctx.extension in (".sh", ".py", ".pl", ".rb", ".php")):
        return None
    if _RE_B64_DECODE.search(ctx.content_sample):
        return RuleMatch(rid, "decodificação base64 detectada em script")
    return None


def _r_eval_exec(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Uso de eval/exec dinâmico em script."""
    if not ctx.content_sample:
        return None
    m = _RE_EVAL_EXEC.search(ctx.content_sample)
    if m:
        snippet = ctx.content_sample[max(0, m.start()-20):m.end()+20]
        return RuleMatch(rid, "eval/exec dinâmico detectado",
                         evidence=snippet.decode("utf-8", errors="replace")[:80])
    return None


def _dl_pipe_exec(buf: bytes) -> bool:
    """downloader ... | interp no mesmo comando, em O(n) (ver _RE_DL_PIPE_TOKEN)."""
    last_dl_end = -1
    for m in _RE_DL_PIPE_TOKEN.finditer(buf):
        if m.group(1) is not None:
            last_dl_end = m.end()
        elif m.group() != b'|':
            last_dl_end = -1
        elif (last_dl_end >= 0 and m.start() - last_dl_end <= _DL_PIPE_GAP
                and _RE_PIPE_INTERP.match(buf, m.start())):
            return True
    return False


def _r_download_execute(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Download seguido de execução (wget/curl | sh)."""
    if not ctx.content_sample:
        return None
    if (_dl_pipe_exec(ctx.content_sample)
            or _RE_DL_SUBST_EXEC.search(ctx.content_sample)):
        return RuleMatch(rid, "padrão download+execução (wget/curl | sh)")
    return None


def _r_reverse_shell(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Padrões de reverse shell (bash -i, nc -e, socat, /dev/tcp)."""
    if not ctx.content_sample:
        return None
    for pattern, desc in [
        (_RE_DEV_TCP,     "/dev/tcp redirect (reverse shell)"),
        (_RE_REVERSE_SH,  "comando de reverse shell (bash -i / nc / socat)"),
    ]:
        if pattern.search(ctx.content_sample):
            return RuleMatch(rid, desc)
    return None


def _r_privesc(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Tentativa de escalação de privilégios."""
    if not ctx.content_sample:
        return None
    m = _RE_PRIVESC.search(ctx.content_sample)
    if m:
        snippet = ctx.content_sample[max(0, m.start()-10):m.end()+10]
        return RuleMatch(rid, "tentativa de escalação de privilégios",
                         evidence=snippet.decode("utf-8", errors="replace")[:80])
    return None


def _r_cron_persistence(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Instalação de persistência via cron."""
    if not ctx.content_sample:
        return None
    if (_RE_CRON_FLAG.search(ctx.content_sample)
            or _RE_CRON_FILE.search(ctx.content_sample)
            or _RE_CRON_INSTALL.search(ctx.content_sample)):
        return RuleMatch(rid, "modificação de cron (possível persistência)")
    return None


def _r_sensitive_files(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """/etc/shadow, /etc/passwd, /etc/sudoers no conteúdo, ou acesso local a
    credencial/wallet (mesma lista de paths de H023, mas sem exigir upload de
    rede — cobre stager/coletor local que só lê/copia pra outro lugar do
    disco antes de uma 2ª etapa, achado real de 2026-09-17: acesso local a
    wallet.dat/id_rsa/keystore/mnemonic/quarantine.key/auth.hash não disparava
    nenhuma das 23 regras se não viesse acompanhado de curl/wget no mesmo
    arquivo (H023 exige o combo, isso aqui cobre o acesso isolado)."""
    if not ctx.content_sample:
        return None
    m = _RE_SHADOW_ETC.search(ctx.content_sample)
    if m:
        return RuleMatch(rid, f"acesso a arquivo sensível: {m.group().decode('utf-8', errors='replace')}")
    buf = ctx.content_sample
    run_end, run_is_pub = -1, False
    for m in _RE_SECRET_PATHS.finditer(buf):
        # nome de arquivo completo logo após o match (ex. "rsa.pub" depois
        # de ".ssh/id_", ou ".pub" depois de "id_rsa" direto) — se terminar
        # em .pub é chave PÚBLICA, não segredo (ver comentário no regex).
        #
        # Rodada 2026-10-18: a versão anterior fazia `buf[m.end():]` (cópia
        # do resto do buffer) + `[\w.-]*` do zero a CADA match — com
        # "id_rsa.pub" repetido sem separador (uma corrida só de [\w.-] que
        # termina em .pub), O(n²): medido ao vivo **266s em 1 MiB** por
        # arquivo, e ~2s com espaço entre as repetições. Agora a corrida é
        # medida uma vez (match por posição, sem cópia) e reaproveitada pelos
        # matches seguintes que caem dentro dela — mesmo resultado, O(n).
        if m.end() >= run_end:
            run_end = _RE_FNAME_TAIL.match(buf, m.end()).end()
            run_is_pub = buf[max(m.end(), run_end - 4):run_end].lower() == b'.pub'
        if run_is_pub and run_end - m.end() >= 4:
            continue
        return RuleMatch(rid, f"acesso local a credencial/wallet: {m.group().decode('utf-8', errors='replace')}")
    return None


def _rm_target_is_critical(target: str) -> bool:
    """True se o alvo do rm é raiz, diretório de sistema, $HOME ou chave/wallet."""
    t = target.strip("'\"")
    t = re.sub(r'/{2,}', '/', t)
    # `/etc/`, `/etc/*`, `/etc/.*`, `/etc/.` -> `/etc`; `/` e `/*` -> ''
    t = re.sub(r'(?:/(?:\.?\*|\.))+$', '', t)
    t = t.rstrip('/')
    return (
        t == ''
        or t in _RM_SYSTEM_DIRS
        or bool(_RE_RM_HOME.match(t))
        or bool(_RE_RM_HOME_KEYS.match(t))
    )


def _r_rm_rf(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """rm recursivo (ou --no-preserve-root) mirando raiz, diretório de
    sistema, $HOME ou chave/wallet. `rm -rf /tmp/build` e `rm -f x.pid`
    são limpeza normal e não disparam."""
    if not ctx.content_sample:
        return None
    for m in _RE_RM_CMD.finditer(ctx.content_sample):
        recursive = no_preserve_root = False
        targets: list[str] = []
        end_of_opts = False
        for tok in m.group(1).decode('utf-8', errors='replace').split():
            if not end_of_opts and tok == '--':
                end_of_opts = True
            elif not end_of_opts and tok.startswith('--'):
                recursive        |= tok == '--recursive'
                no_preserve_root |= tok == '--no-preserve-root'
            elif not end_of_opts and tok.startswith('-') and len(tok) > 1:
                recursive |= any(c in 'rR' for c in tok[1:])
            else:
                targets.append(tok)
        if no_preserve_root:
            return RuleMatch(rid, "comando destrutivo: rm --no-preserve-root")
        if recursive:
            for t in targets:
                if _rm_target_is_critical(t):
                    return RuleMatch(rid, f"comando destrutivo: rm -r em {t}")
    return None


def _r_fork_bomb(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Fork bomb clássica :(){ :|:& };: ou renomeada (mesma estrutura com
    outro nome de função, ver H011 em _RE_FORK_BOMB_GENERIC)."""
    if not ctx.content_sample:
        return None
    if _RE_FORK_BOMB.search(ctx.content_sample):
        return RuleMatch(rid, "fork bomb detectada")
    if _RE_FORK_BOMB_GENERIC.search(ctx.content_sample):
        return RuleMatch(rid, "fork bomb detectada (função renomeada)")
    return None


def _r_history_deletion(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Deleção de histórico de comandos (técnica de evasão)."""
    if not ctx.content_sample:
        return None
    if _RE_HISTORY_DEL.search(ctx.content_sample):
        return RuleMatch(rid, "deleção de histórico de comandos (evasão)")
    return None


def _decoder_pipe_shell(buf: bytes) -> bool:
    """decoder (base64 -d / xxd -r / openssl enc ... -d / rev) | sh, em O(n)."""
    # Rodada 2026-10-19: mesmo bug achado em _exfil_net — "openssl enc\s" e
    # "base64\s+-d" podem consumir o \n, que aí não vira token separador
    # ("rev x openssl enc\n|sh" disparava, a regex antiga não). Achado por
    # fuzz diferencial; agora o \n é rastreado dentro de qualquer token.
    dec_end = ossl_end = last_nl = -1
    for m in _RE_OBFUSC_TOKEN.finditer(buf):
        if m.group(1) == b'|':
            if (dec_end > last_nl
                    and m.start() - dec_end <= _OBFUSC_GAP
                    and _RE_PIPE_SHELL.match(buf, m.start())):
                return True
            dec_end = ossl_end = -1
        elif m.group(2) is not None:
            dec_end = m.end()
        elif m.group(3) is not None:
            ossl_end = m.end()
        elif (m.group(4) is not None and ossl_end > last_nl
                and m.start() - ossl_end <= _OBFUSC_GAP):
            dec_end = m.end()
        nl = m.group().rfind(b'\n')
        if nl >= 0:
            last_nl = m.start() + nl
    return False


def _r_obfuscation(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Ofuscação de shell script (variáveis longas, hex escapes)."""
    if not ctx.content_sample:
        return None
    if not ctx.is_script and ctx.extension not in (".sh", ".bash", ".zsh"):
        return None
    if (_RE_OBFUSC_SH.search(ctx.content_sample)
            or _decoder_pipe_shell(ctx.content_sample)):
        return RuleMatch(rid, "ofuscação de código detectada em script")
    return None


def _r_ptrace_ld_preload(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """ptrace() (só ELF, é syscall nativa) ou LD_PRELOAD/ld.so.preload
    (ELF OU script — é técnica de env var/config, não exige binário
    compilado; dropper em shell setando LD_PRELOAD pra sequestrar libs
    de um processo alvo, ex. wallet CLI/bot, é o vetor mais comum)
    → possível rootkit/injector."""
    if not ctx.content_sample:
        return None
    if ctx.is_elf and _RE_PTRACE_CALL.search(ctx.content_sample):
        return RuleMatch(rid, "uso de ptrace() detectado (possível debugger/injector malicioso)")
    is_script_like = ctx.is_script or ctx.extension in (".sh", ".bash", ".zsh")
    if (ctx.is_elf or is_script_like) and _RE_LD_PRELOAD.search(ctx.content_sample):
        return RuleMatch(rid, "LD_PRELOAD/ld.so.preload detectado (possível hijack de biblioteca dinâmica)")
    return None


def _r_memfd_proc(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """memfd_create ou acesso a /proc/self/mem → fileless malware."""
    if not ctx.content_sample:
        return None
    if _RE_MEMFD.search(ctx.content_sample):
        return RuleMatch(rid, "técnica fileless: memfd_create ou /proc/self/mem")
    return None


def _elf_shnum_phnum(content: bytes) -> Optional[tuple[int, int]]:
    """Lê `e_shnum`/`e_phnum` do header ELF (32 ou 64 bits, qualquer
    endianness). Retorna None se não tiver bytes suficientes."""
    if len(content) < 5 or content[:4] != b"\x7fELF":
        return None
    is_64   = content[4] == 2            # EI_CLASS: 1=32-bit, 2=64-bit
    is_be   = len(content) > 5 and content[5] == 2  # EI_DATA: 1=LE, 2=BE
    fmt_end = ">" if is_be else "<"
    if is_64:
        # e_phnum @56 (H), e_shnum @60 (H) — precisa de 62 bytes
        if len(content) < 62:
            return None
        phnum = struct.unpack_from(fmt_end + "H", content, 56)[0]
        shnum = struct.unpack_from(fmt_end + "H", content, 60)[0]
    else:
        # e_phnum @44 (H), e_shnum @48 (H) — precisa de 50 bytes
        if len(content) < 50:
            return None
        phnum = struct.unpack_from(fmt_end + "H", content, 44)[0]
        shnum = struct.unpack_from(fmt_end + "H", content, 48)[0]
    return (shnum, phnum)


def _elf_section_table_missing(content: bytes, file_size: Optional[int]) -> bool:
    """True se o ELF não tem tabela de section headers *crível*.

    Rodada 2026-10-21: a checagem antiga era só `e_shnum == 0`. Testado
    ao vivo com UPX 4.2.4 real: reescrever 2 bytes (`e_shnum` = 31) no
    `/bin/ls` empacotado, sem tocar em mais nada, mantém o binário
    executando e evadia o sinal estrutural (o kernel não lê sections).
    Agora `e_shnum > 0` só conta como tabela real se `e_shoff != 0`,
    `e_shentsize` for o tamanho do formato (64/40) e a tabela couber no
    arquivo (quando o tamanho é conhecido). `e_shnum == 0` com `e_shoff`
    != 0 é a numeração estendida do gABI (>= 0xff00 sections, contagem
    real em sh[0].sh_size), não ausência de tabela."""
    if len(content) < 64 or content[:4] != b"\x7fELF":
        return False
    is_64 = content[4] == 2
    e     = ">" if content[5] == 2 else "<"
    if is_64:
        shoff = struct.unpack_from(e + "Q", content, 40)[0]
        shentsize, shnum = struct.unpack_from(e + "HH", content, 58)
        want = 64
    else:
        shoff = struct.unpack_from(e + "I", content, 32)[0]
        shentsize, shnum = struct.unpack_from(e + "HH", content, 46)
        want = 40
    if shnum == 0:
        return shoff == 0
    if shoff == 0 or shentsize != want:
        return True
    return file_size is not None and shoff + shnum * shentsize > file_size


_PT_LOAD, _PT_DYNAMIC, _PT_INTERP = 1, 2, 3


def _elf_packed_load_layout(content: bytes) -> bool:
    """Layout de program headers típico de packer (UPX): nenhum
    PT_INTERP/PT_DYNAMIC, no máximo 2 PT_LOAD, e algum PT_LOAD com
    memsz >= 8x filesz (o espaço onde o stub descomprime o original).

    Rodada 2026-10-21: program headers são o que o kernel usa pra mapear
    e executar — ao contrário de sections/strings, não dá pra forjar sem
    quebrar a execução. Medido ao vivo: 9/9 binários UPX 4.2.4 reais
    (ls PIE, gh e docker-compose Go estáticos, python3, gzip do klibc,
    o próprio upx) batem, 2 PT_LOAD e razão 36x a 19000x. Contra 5040 ELFs
    executáveis/shared reais desta VPS (/usr, /opt, /home, /var/lib):
    zero. Os estáticos legítimos sem PT_DYNAMIC com bss grande (Go: gh,
    docker-compose, esbuild; klibc) têm 3-4 PT_LOAD."""
    if len(content) < 64 or content[:4] != b"\x7fELF":
        return False
    is_64 = content[4] == 2
    e     = ">" if content[5] == 2 else "<"
    if is_64:
        phoff = struct.unpack_from(e + "Q", content, 32)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", content, 54)
        fmt = e + "I4xQQQQQ"     # p_type, (p_flags), p_offset..p_memsz
    else:
        phoff = struct.unpack_from(e + "I", content, 28)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", content, 42)
        fmt = e + "IIIIII"       # p_type, p_offset..p_memsz
    need = struct.calcsize(fmt)
    if phnum == 0 or phnum > 64 or phentsize < need:
        return False
    loads: list[tuple[int, int]] = []
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + need > len(content):
            return False
        p_type, _, _, _, filesz, memsz = struct.unpack_from(fmt, content, off)
        if p_type in (_PT_DYNAMIC, _PT_INTERP):
            return False
        if p_type == _PT_LOAD:
            loads.append((filesz, memsz))
    if not 0 < len(loads) <= 2:
        return False
    return any(memsz > 0 and memsz >= 8 * filesz for filesz, memsz in loads)


def _r_packed_upx(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Binário ELF comprimido com UPX.

    Rodada 2026-10-10: `_RE_PACKED_UPX` só olhava as strings `UPX!`/`This
    file is packed`, que ficam no stub do des-empacotador só pra
    identificação humana — não são usadas pelo loader do kernel pra
    executar o binário. Testado ao vivo: baixar o UPX real (sem root,
    binário estático da release oficial), empacotar `/bin/ls` de verdade
    e sobrescrever as duas strings de assinatura por bytes aleatórios
    (`UPX!`→`XXXX`, `This file is packed`→`XXXXXXXXXXXXXXXXXXXX`) produz
    um binário que **continua executando perfeitamente** (mesmo
    comportamento/saída do original) e evade 100% a regex — evasão
    trivial de 2 patches de bytes, sem precisar entender nada do formato
    UPX além de "apagar a string que o AV procura".

    Como defesa em profundidade, soma-se um sinal estrutural que a
    evasão acima não quebra: o UPX (por padrão, pra reduzir tamanho)
    gera um binário com **zero section headers** (`e_shnum == 0`) e só
    uns poucos program headers (3 no teste ao vivo, contra 11-14 em
    binários normais do sistema). Testado contra 1145 ELFs reais de
    `/usr/bin` e `/usr/lib` desta VPS: nenhum tinha `e_shnum == 0`
    (nem mesmo depois de `strip --strip-all`, que remove símbolos mas
    mantém a tabela de sections) — sinal raro em uso legítimo neste
    ambiente. Limiar de `phnum <= 4` é margem de segurança sobre o 3
    observado, não um valor exato medido contra uma amostra maior.

    **Limitação conhecida, não resolvida hoje**: esse sinal estrutural
    também é, em teoria, evadível — bastaria reescrever `e_shnum`/`e_phnum`
    no header pra um valor não-zero (o loader do kernel Linux não lê a
    tabela de sections pra executar, só os program headers, então um
    valor falso não quebraria a execução). Isso exige entender o formato
    ELF, não só "apagar uma string", mas não é uma barreira alta pra quem
    já está empacotando binário deliberadamente. Não implementei checagem
    de consistência mais profunda (ex. validar se `e_shoff` aponta pra
    dados plausíveis) nesta rodada — registrado como possível próxima
    frente se o Matheus achar que vale o escopo.

    Rodada 2026-10-21: limitação acima confirmada ao vivo (2 bytes bastam)
    e fechada em duas camadas — `_elf_section_table_missing` (tabela de
    sections precisa ser coerente) e `_elf_packed_load_layout` (layout de
    PT_LOAD, que o kernel usa e não dá pra forjar sem quebrar a execução).
    Resta evasão por packer que gere 3+ PT_LOAD ou PT_DYNAMIC falso.
    """
    if not ctx.content_sample or not ctx.is_elf:
        return None
    if _RE_PACKED_UPX.search(ctx.content_sample):
        return RuleMatch(rid, "binário comprimido com UPX (técnica de evasão)")
    shnum_phnum = _elf_shnum_phnum(ctx.content_sample)
    if shnum_phnum is not None:
        _, phnum = shnum_phnum
        if (0 < phnum <= 4
                and _elf_section_table_missing(ctx.content_sample, ctx.file_size)):
            return RuleMatch(
                rid,
                "binário ELF sem tabela de section headers e poucos "
                "program headers (indicador estrutural de packing, "
                "ex. UPX com strings de assinatura removidas)",
            )
    if _elf_packed_load_layout(ctx.content_sample):
        return RuleMatch(
            rid,
            "binário ELF com layout de segmentos de packer (sem "
            "PT_INTERP/PT_DYNAMIC, <=2 PT_LOAD, memsz >> filesz) — "
            "indicador estrutural de packing que sobrevive a forjar "
            "sections/strings",
        )
    return None


# Resolvers DNS públicos: malware usa (checagem de conectividade, descobrir
# o IP local), mas não são C2. nmcli/nmtui embutem 8.8.8.8 + 8.8.4.4.
_PUBLIC_RESOLVERS = frozenset({
    b"8.8.8.8", b"8.8.4.4", b"1.1.1.1", b"1.0.0.1", b"9.9.9.9",
    b"149.112.112.112", b"208.67.222.222", b"208.67.220.220",
})
# Root servers DNS (a–m; B tem 3 endereços na história): root hints do
# dirmngr/unbound/bind. 2026-10-25, único H017 restante do dirmngr.
_DNS_ROOT_SERVERS = frozenset({
    b"198.41.0.4", b"170.247.170.2", b"199.9.14.201", b"192.228.79.201",
    b"192.33.4.12", b"199.7.91.13", b"192.203.230.10", b"192.5.5.241",
    b"192.112.36.4", b"198.97.190.53", b"192.36.148.17", b"192.58.128.30",
    b"193.0.14.129", b"199.7.83.42", b"202.12.27.33",
})


def _net(cidr: str) -> tuple[int, int]:
    base, bits = cidr.split("/")
    mask = (0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF
    return int.from_bytes(bytes(int(x) for x in base.split(".")), "big"), mask


# Faixas não-globais/não-unicast do registro IANA (as mesmas que tiram o
# `is_global` do `ipaddress`, + multicast). Máscara de inteiro em vez de
# `ipaddress.IPv4Address`: com 1 MiB de quads únicos o `ipaddress` levava
# 1,4s; isto leva bem menos (ver EK-Protection.md, 2026-10-24).
_NON_GLOBAL_V4 = tuple(_net(c) for c in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
))


def _is_c2_candidate_ip(ip: bytes) -> bool:
    """IP que pode ser C2: global e unicast (tira RFC1918, loopback, 0/8,
    CGNAT, link-local, TEST-NET, multicast, 240/4), fora dos resolvers
    públicos e sem cara de OID/versão.

    Medido em 2026-10-24 nos 5575 ELFs da VPS: H017 disparava em 100, todos
    falso positivo. A maioria era OID de X.509/LDAP/SNMP com 4 arcos, que
    é formalmente um IPv4 válido (`2.5.29.19`, `1.3.6.1`, `1.3.101.112`), e
    versão (`1.2.3.3` do zlib). OID começa com arco 0/1/2 e o 2º arco é
    < 40 pra 0/1 (X.660), por isso `o[0] <= 2 and o[1] < 40` sai. Custo:
    C2 real em 1.0–1.39.x.x / 2.0–2.39.x.x deixa de contar. Final .0/.255
    (rede/broadcast, e versões tipo `13.0.10.0`) também sai."""
    o = [int(x) for x in ip.split(b".")]
    if max(o) > 255:
        return False
    if o[0] <= 2 and o[1] < 40:
        return False
    if o[3] in (0, 255) or ip in _PUBLIC_RESOLVERS or ip in _DNS_ROOT_SERVERS:
        return False
    n = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]
    return not any((n & mask) == base for base, mask in _NON_GLOBAL_V4)


def _r_hardcoded_ip(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """IPs hardcoded no binário (possível C2). Conta IPs distintos: o
    mesmo IP repetido 5x (era o caso de `1.101.3.4` nos módulos do grub)
    não é evidência de 2 destinos."""
    if not ctx.content_sample or not ctx.is_elf:
        return None
    # Dedup antes de classificar e para no 5º (só 5 vão pra evidência):
    # 1 MiB denso de OID/IP custava 0,5–0,7s validando cada ocorrência.
    seen: set[bytes] = set()
    found: list[str] = []
    for m in _RE_IP_HARDCODED.finditer(ctx.content_sample):
        ip = m.group()
        if ip in seen:
            continue
        seen.add(ip)
        if _is_c2_candidate_ip(ip):
            found.append(ip.decode("ascii"))
            if len(found) == 5:
                break
    external = sorted(found)
    if len(external) >= 2:
        return RuleMatch(rid, f"{len(external)} IPs externos hardcoded",
                         evidence=", ".join(external[:5]))
    return None


def _r_crypto_strings(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Strings de carteiras crypto (possível cryptominer)."""
    if not ctx.content_sample:
        return None
    data = ctx.content_sample
    matches = [m.group() for m in _RE_BTC_LEGACY.finditer(data) if _base58check_ok(m.group())]
    matches += [m.group() for m in _RE_BTC_BECH32.finditer(data) if _bech32_ok(m.group())]
    matches += _RE_ETH_ADDR.findall(data)
    matches += _RE_XMR_ADDR.findall(data)
    if matches:
        return RuleMatch(rid, f"{len(matches)} possível(is) endereço(s) de carteira crypto",
                         evidence=matches[0].decode("utf-8", errors="replace")[:40])
    return None


# Rodada 2026-10-23: H024 (config de cryptominer). O `config.json` do xmrig
# é onde a carteira fica de verdade, e o monitor em tempo real nunca o
# escaneava (só extensões executáveis). Rodar as 23 regras em todo config
# novo não serve: medido contra os 4527 .json/.yaml/.yml/.conf/.toml desta
# VPS, 158 (3,5%) davam suspeito, a maioria H009 (chave "privateKey",
# "keystore", "mnemonic" em config/fixture de repo) e H018 (endereço real
# com checksum válido em fixture de repo cripto). Nenhum era minerador.
# H024 exige as duas coisas no mesmo arquivo: endereço de carteira (mesmo
# matcher do H018, com checksum) + indicador de minerador. Os indicadores
# são específicos de minerador: esquema stratum (protocolo de pool),
# `donate-level` (opção do xmrig, em config e em CLI) e `"algo"` com nome de
# algoritmo de mineração.
_RE_MINER_HINT = re.compile(
    rb'stratum2?\+(?:tcp|ssl|tls)://|'
    rb'["\'-]donate-level["\'=:\s]|'
    rb'"algo"\s*:\s*"(?:rx/|cn/|cn-|randomx|kawpow|ethash|etchash|autolykos|argon2|ghostrider)',
    re.I,
)


def _r_miner_config(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Carteira crypto + indicador de minerador (pool stratum, donate-level,
    algoritmo de mineração) no mesmo arquivo."""
    if not ctx.content_sample:
        return None
    hint = _RE_MINER_HINT.search(ctx.content_sample)
    if not hint:
        return None
    wallet = _r_crypto_strings(ctx, rid)
    if wallet is None:
        return None
    hint_txt = hint.group().decode('utf-8', errors='replace').strip('"\'-=: \t\r\n')
    return RuleMatch(rid, f"carteira + {hint_txt}", evidence=wallet.evidence)


# Rodada 2026-10-28: o mesmo indicador do H024 na cmdline de processo
# (usado pelo ProcWatcher). Minerador lançado por dropper costuma vir sem
# config.json, tudo na linha de comando: `kdevtmpfsi -o pool:443 -u <carteira>`
# ou `xmrig -o stratum+tcp://... --donate-level 1`. Exige 2 sinais distintos,
# assim `grep stratum+tcp:// x`, `curl -o a:80` ou um `geth` com endereço 0x
# no argv não disparam sozinhos.
_RE_CMD_STRATUM = re.compile(r'stratum2?\+(?:tcp|ssl|tls)://', re.I)
_RE_CMD_ALGO    = re.compile(
    r'(?:rx/|cn/|cn-|randomx|kawpow|ethash|etchash|autolykos|argon2|ghostrider)', re.I)
_RE_CMD_POOL    = re.compile(r'(?:[a-z][a-z0-9+]*://)?(?:[\w-]+\.)+[\w-]+:\d{2,5}/?', re.I)


def cmdline_miner_signals(argv: list[str]) -> list[str]:
    """Sinais de minerador na cmdline: pool stratum, `--donate-level`,
    `-a/--algo` de mineração, `-o/--url host:porta`, carteira com checksum.
    Devolve a lista de sinais distintos (o chamador decide o limiar)."""
    signals: list[str] = []

    def add(s: str) -> None:
        if s not in signals:
            signals.append(s)

    for i, arg in enumerate(argv):
        flag, eq, inline = arg.partition('=')
        nxt = inline if eq else (argv[i + 1] if i + 1 < len(argv) else '')
        if _RE_CMD_STRATUM.search(arg):
            add('stratum')
        if flag == '--donate-level':
            add('donate-level')
        if flag in ('-a', '--algo') and _RE_CMD_ALGO.match(nxt):
            add('algo')
        if flag in ('-o', '--url') and _RE_CMD_POOL.fullmatch(nxt):
            add('pool')
    if argv and _r_crypto_strings(
            HeuristicContext(path='', content_sample=' '.join(argv).encode('utf-8', 'replace')),
            '') is not None:
        add('carteira')
    return signals


def _base58check_ok(addr: bytes) -> bool:
    """Endereço BTC legado (P2PKH 0x00 / P2SH 0x05) com checksum sha256d
    válido. Chance de corrida aleatória passar: 2^-32 × versão certa."""
    n = 0
    for c in addr:
        n = n * 58 + _B58_INDEX[c]
    pad = len(addr) - len(addr.lstrip(b'1'))
    try:
        raw = b'\x00' * pad + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    except OverflowError:
        return False
    if len(raw) != 25 or raw[0] not in (0x00, 0x05):
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def _bech32_ok(addr: bytes) -> bool:
    """Endereço BTC segwit (bc1...) com checksum bech32/bech32m válido.
    Mixed-case é inválido pela BIP173."""
    if addr != addr.lower() and addr != addr.upper():
        return False
    addr = addr.lower()
    values = [c >> 5 for c in b'bc'] + [0] + [c & 31 for c in b'bc']
    values += [_BECH32_CHARSET.index(c) for c in addr[3:]]
    chk = 1
    for v in values:
        chk = ((chk & 0x1ffffff) << 5) ^ v ^ _BECH32_GEN[chk >> 25]
    return chk in _BECH32_CONSTS


def _r_c2_beacon(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Padrão de beacon C2: sleep() + requisição de rede, em qualquer ordem
    (loops reais de beacon tanto fazem "sleep depois request" quanto
    "request depois sleep" — a versão anterior só cobria a 1a ordem).
    Word-boundary em curl/wget/nc: sem isso "nc" batia como substring de
    qualquer palavra comum (function, sync, balance, announce...),
    gerando falso-positivo crítico (auto-quarentena) em script benigno
    que só por acaso tinha um "sleep N" antes."""
    if not ctx.content_sample:
        return None
    if _RE_C2_SLEEP.search(ctx.content_sample) and _RE_C2_NET.search(ctx.content_sample):
        return RuleMatch(rid, "padrão de beacon C2: sleep + requisição de rede")
    return None


def _r_chmod_plus_x(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """chmod +x em script (auto-execução após download)."""
    if not ctx.content_sample:
        return None
    if not (ctx.is_script or ctx.extension in (".sh", ".py", ".pl")):
        return None
    has_chmod = bool(_RE_CHMOD_X.search(ctx.content_sample))
    has_wget  = bool(_RE_WGET_CURL.search(ctx.content_sample))
    if has_chmod and has_wget:
        return RuleMatch(rid, "download + chmod +x (auto-instalação)")
    return None


_HIDDEN_EXEC_ALLOWLIST = {".xsession", ".xinitrc", ".Xclients"}


def _is_direct_home_dir(dirname: str) -> bool:
    """``/home/<user>`` ou ``/root``, sem subdiretório — é exatamente onde
    display/session managers (lightdm, gdm, xdm, ``startx``) procuram e
    executam ``.xsession``/``.xinitrc``/``.Xclients`` de verdade. Caminho
    aninhado (ex. ``/home/user/.config/.xsession``) não é onde o DM olha,
    então não ganha a mesma confiança."""
    if dirname == "/root":
        return True
    parts = dirname.split("/")
    return len(parts) == 3 and parts[1] == "home" and parts[2] != ""


# Áreas graváveis por qualquer usuário, onde dropper cai primeiro (um
# www-data comprometido não escreve em mais nada). H021/H022, 2026-10-24.
_STAGING_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")


def _in_staging_dir(path: str) -> bool:
    return path.startswith(_STAGING_DIRS)


def _hidden_dir_in_staging(path: str) -> Optional[str]:
    """Diretório oculto no caminho de um arquivo em /tmp, /var/tmp ou
    /dev/shm — o padrão de botnet de mineração: Outlaw em
    ``/tmp/.X25-unix/.rsync/c/``, TeamTNT/Kinsing em ``/tmp/.ICE-unix/``
    e ``/dev/shm/.x/``. O nome do arquivo não começa com ponto, então o
    H021 antigo (só basename) não via. Medido 2026-10-24: 1212 executáveis
    sob diretório oculto na VPS (``~/.nvm``, ``~/.cache``, ``~/.local``...),
    **zero** deles em área temporária — por isso só lá."""
    if not _in_staging_dir(path):
        return None
    parts = path.split("/")[:-1]
    for i, part in enumerate(parts):
        if part.startswith(".") and part not in (".", ".."):
            return "/".join(parts[:i + 1])
    return None


def _r_hidden_executable(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Arquivo oculto (começa com .) com bit de execução — exceto os
    scripts de início de sessão X padrão do sistema quando estão direto
    na home do usuário/root. Achado ao vivo: ``/etc/skel/.xsession``
    (shipped por padrão em Debian/Ubuntu, copiado pra TODA conta nova) e
    `/home/hermes/.xsession` têm mode 755 e são shell scripts legítimos —
    display managers os executam diretamente por design, não é evasão
    nem uso incomum. Sem a exceção, qualquer sistema com ambiente desktop
    dispararia essa regra em praticamente toda conta de usuário."""
    import os
    name = os.path.basename(ctx.path)
    if not ctx.is_executable:
        return None
    if not name.startswith("."):
        hidden_dir = _hidden_dir_in_staging(ctx.path)
        if hidden_dir:
            return RuleMatch(
                rid, f"executável dentro de diretório oculto em área "
                     f"temporária: {hidden_dir}/.../{name}")
        return None
    dirname = os.path.dirname(ctx.path)
    if name in _HIDDEN_EXEC_ALLOWLIST and _is_direct_home_dir(dirname):
        return None
    return RuleMatch(rid, f"arquivo oculto executável: {name}")


def _r_secret_exfiltration(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Leitura de segredo/chave (própria do EK-Protection ou de wallet)
    combinada com upload de rede (curl -d/-F/-T, wget --post-data) —
    padrão de exfiltração, não coberto por H009 (só /etc/shadow&cia) nem
    por H019 (exige sleep+loop de beacon, não upload único). Credencial de
    servidor (.env, .aws/credentials, .pgpass…) só conta quando o próprio
    arquivo é o que sai — ver `_exfil_server_cred`."""
    if not ctx.content_sample:
        return None
    buf = ctx.content_sample
    m = _exfil_wallet_secret(buf) or _exfil_server_cred(buf) or _exfil_dump_pipe(buf)
    if not m:
        return None
    return RuleMatch(
        rid,
        f"leitura de segredo ({m.group().decode('utf-8', errors='replace')}) + upload de rede (exfiltração)",
    )


def _exfil_wallet_secret(buf: bytes) -> "Optional[re.Match[bytes]]":
    """Carteira/chave: segredo em qualquer ponto + canal de envio em qualquer ponto."""
    m = _exfil_secret(buf, _RE_SECRET_PATHS)
    if not m or _exfil_net(buf):
        return m
    shell, code = _exfil_net_other(buf)
    if shell:
        return m
    return _exfil_secret(buf, _RE_STRONG_SECRET) if code else None


_RE_PY_INTERP_NAME = re.compile(r"^python3?(\.\d+)?$")
_NVM_BIN_NAMES      = {"node", "npm", "npx", "corepack"}


def _is_venv_bin_interpreter(path: str, name: str) -> bool:
    """``.../venv/bin/python`` ou ``.../.venv/bin/python3.12`` — toda
    virtualenv Python (via ``venv``/``virtualenv``/``pip``) copia o
    interpretador real pra dentro de ``<venv>/bin/`` sem extensão, mesma
    convenção de nomenclatura do ``/usr/bin/python3`` já excluído pelos
    std_dirs — só muda o diretório onde a cópia mora."""
    import os
    if not _RE_PY_INTERP_NAME.match(name):
        return False
    parent = os.path.dirname(path)
    grandparent = os.path.dirname(parent)
    return (os.path.basename(parent) == "bin"
            and os.path.basename(grandparent).endswith("venv"))


def _is_nvm_bin(path: str, name: str) -> bool:
    """``.../.nvm/versions/node/vX.Y.Z/bin/{node,npm,npx,corepack}`` —
    instalação padrão do nvm, binários reais do Node.js sem extensão."""
    return name in _NVM_BIN_NAMES and "/.nvm/versions/node/" in path


def _is_node_modules_binary(path: str) -> bool:
    """Qualquer binário ELF sem extensão dentro de uma árvore
    ``node_modules/`` — convenção do npm/yarn/pnpm pra pacotes que
    distribuem binário nativo (ex. esbuild), gerenciada pelo próprio
    gerenciador de pacotes, não um local onde se espera um dropper manual."""
    return "/node_modules/" in path


def _is_playwright_cache_binary(path: str) -> bool:
    """``~/.cache/ms-playwright/...`` — binários de browser (Chromium,
    ffmpeg) baixados pelo próprio Playwright, cache fixo e conhecido da
    ferramenta."""
    return "/.cache/ms-playwright/" in path


def _is_update_alternatives_symlink(path: str) -> bool:
    """``/etc/alternatives/<nome>`` — symlinks geridos pelo próprio
    ``update-alternatives`` do Debian/Ubuntu, só graváveis por root."""
    import os
    return os.path.dirname(path) == "/etc/alternatives"


# H022, 2026-10-24: ELF com extensão de texto/imagem/dado é disfarce
# (`/tmp/update.png`, `kdevtmpfsi.log`). Antes qualquer extensão saía da
# regra. Medido nos 5575 ELFs da VPS: nenhum com extensão desta lista; as
# extensões reais de ELF são .so, .so.N, .o, .mod, .node, .cgi, .real, .img.
_MASQUERADE_EXTENSIONS = frozenset({
    ".txt", ".log", ".md", ".csv", ".json", ".yaml", ".yml", ".xml",
    ".html", ".htm", ".css", ".js", ".ini", ".cfg", ".conf", ".toml",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".mp3", ".mp4", ".wav",
    ".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar",
    ".sh", ".py", ".pl", ".rb", ".php", ".pid", ".lock", ".sql",
})


def _r_no_extension_elf(ctx: HeuristicContext, rid: str) -> Optional[RuleMatch]:
    """Binário ELF sem extensão em local não-padrão.

    Achado ao vivo (escaneados 32278 arquivos candidatos fora dos
    std_dirs nesta VPS real): 131 ELFs sem extensão legítimos, nenhum
    deles um dropper — cópias de interpretador em virtualenv (``.venv/
    bin/python``), binários do nvm (``~/.nvm/versions/node/*/bin/node``),
    binários nativos distribuídos via npm dentro de ``node_modules/``
    (ex. ``esbuild``), cache de browser do Playwright
    (``~/.cache/ms-playwright/``) e symlinks do ``update-alternatives``
    em ``/etc/alternatives/``. Essas 5 convenções, sozinhas, já geravam
    ~130 falsos positivos numa única máquina de desenvolvimento comum —
    cada ``pip venv``/``npm install``/``npx playwright install`` novo
    dispararia a regra via o piso de severidade (H022 isolado força
    risk_level ``médio`` independente do score agregado, ver
    ``_calculate_score``)."""
    import os
    std_dirs = ("/usr/", "/bin/", "/sbin/", "/lib/", "/opt/")
    if not ctx.is_elf:
        return None
    if ctx.extension in _MASQUERADE_EXTENSIONS:
        return RuleMatch(rid, f"binário ELF disfarçado de {ctx.extension}: "
                              f"{ctx.path}")
    if ctx.extension != "":
        return None
    if any(ctx.path.startswith(d) for d in std_dirs):
        return None
    name = os.path.basename(ctx.path)
    # As exceções abaixo são convenção de caminho, e caminho em /tmp o
    # atacante cria com mkdir: `/tmp/node_modules/xmrig`,
    # `/dev/shm/.cache/ms-playwright/kdevtmpfsi` e `/tmp/x/.venv/bin/python3`
    # passavam (2026-10-24). Em área temporária não vale exceção.
    if _in_staging_dir(ctx.path):
        return RuleMatch(rid, f"binário ELF sem extensão em local não-padrão: {ctx.path}")
    if (_is_venv_bin_interpreter(ctx.path, name)
            or _is_nvm_bin(ctx.path, name)
            or _is_node_modules_binary(ctx.path)
            or _is_playwright_cache_binary(ctx.path)
            or _is_update_alternatives_symlink(ctx.path)):
        return None
    return RuleMatch(rid, f"binário ELF sem extensão em local não-padrão: {ctx.path}")


# ---------------------------------------------------------------------------
# Catálogo de regras
# ---------------------------------------------------------------------------

ALL_RULES: list[HeuristicRule] = [
    HeuristicRule("H001", "Alta Entropia em Executável",
                  "Executável com entropia de Shannon > 7.2 (packed/cifrado)",
                  "médio", 6, ("binary", "evasion", "packing"),
                  _match_fn=_r_high_entropy),

    HeuristicRule("H002", "Executável em Diretório Suspeito",
                  "Executável em /tmp, /dev/shm, /var/tmp",
                  "alto", 7, ("location", "dropper"),
                  _match_fn=_r_exec_in_tmp),

    HeuristicRule("H003", "Decodificação Base64 em Script",
                  "Script usa base64 decode (técnica de ofuscação)",
                  "médio", 5, ("script", "obfuscation"),
                  _match_fn=_r_base64_decode),

    HeuristicRule("H004", "eval/exec Dinâmico",
                  "Script executa código dinâmico via eval/exec",
                  "médio", 6, ("script", "obfuscation", "code_injection"),
                  _match_fn=_r_eval_exec),

    HeuristicRule("H005", "Download + Execução",
                  "wget/curl com pipe para sh (dropper clássico)",
                  "alto", 8, ("script", "dropper", "network"),
                  _match_fn=_r_download_execute),

    HeuristicRule("H006", "Reverse Shell",
                  "Padrões de reverse shell (bash -i, nc -e, /dev/tcp)",
                  "crítico", 10, ("network", "shell", "backdoor"),
                  _match_fn=_r_reverse_shell),

    HeuristicRule("H007", "Escalação de Privilégios",
                  "Tentativa de sudo -i, su, pkexec",
                  "alto", 7, ("privilege", "escalation"),
                  _match_fn=_r_privesc),

    HeuristicRule("H008", "Persistência via Cron",
                  "Modificação de crontab ou /etc/cron",
                  "alto", 7, ("persistence", "cron"),
                  _match_fn=_r_cron_persistence),

    HeuristicRule("H009", "Acesso a Arquivos Sensíveis",
                  "/etc/shadow, /etc/passwd, /etc/sudoers, /etc/gshadow, "
                  "/etc/security/opasswd, chave privada de host SSH "
                  "(/etc/ssh/ssh_host_*_key), ou credencial/wallet local "
                  "(wallet.dat, id_rsa, keystore, mnemonic, quarantine.key, "
                  "auth.hash) sem exigir upload de rede — chave PÚBLICA "
                  "(.pub) não dispara",
                  "alto", 8, ("sensitive", "credential", "wallet"),
                  _match_fn=_r_sensitive_files),

    HeuristicRule("H010", "Comando Destrutivo",
                  "rm -rf em paths do sistema",
                  "crítico", 9, ("destructive", "wiper"),
                  _match_fn=_r_rm_rf),

    HeuristicRule("H011", "Fork Bomb",
                  "Padrão :(){ :|:& } detectado",
                  "crítico", 10, ("dos", "fork_bomb"),
                  _match_fn=_r_fork_bomb),

    HeuristicRule("H012", "Deleção de Histórico",
                  "history -c ou HISTFILE=/dev/null (evasão forense)",
                  "médio", 5, ("evasion", "forensics"),
                  _match_fn=_r_history_deletion),

    HeuristicRule("H013", "Ofuscação de Shell",
                  "Variáveis excessivamente longas ou hex escapes em massa",
                  "médio", 6, ("script", "obfuscation"),
                  _match_fn=_r_obfuscation),

    HeuristicRule("H014", "ptrace / LD_PRELOAD",
                  "ptrace() em binário ELF, ou LD_PRELOAD/ld.so.preload em "
                  "ELF ou script (injeção/rootkit/hijack de biblioteca)",
                  "crítico", 9, ("binary", "script", "rootkit", "injection"),
                  _match_fn=_r_ptrace_ld_preload),

    HeuristicRule("H015", "Técnica Fileless",
                  "memfd_create ou /proc/self/mem (execução sem arquivo)",
                  "crítico", 10, ("binary", "fileless", "evasion"),
                  _match_fn=_r_memfd_proc),

    HeuristicRule("H016", "Binário Comprimido UPX",
                  "ELF comprimido com UPX (técnica de evasão)",
                  "médio", 4, ("binary", "packing", "evasion"),
                  _match_fn=_r_packed_upx),

    HeuristicRule("H017", "IPs Externos Hardcoded",
                  "IPs externos embutidos no binário (possível C2)",
                  "alto", 6, ("network", "c2", "binary"),
                  _match_fn=_r_hardcoded_ip),

    HeuristicRule("H018", "Strings de Wallet Crypto",
                  "Endereços de carteira Bitcoin/Ethereum (cryptominer)",
                  "alto", 7, ("crypto", "miner"),
                  _match_fn=_r_crypto_strings),

    HeuristicRule("H019", "Beacon C2",
                  "Padrão sleep + requisição de rede (beaconing)",
                  "crítico", 9, ("network", "c2", "persistence"),
                  _match_fn=_r_c2_beacon),

    HeuristicRule("H020", "Download + chmod +x",
                  "Script que baixa e torna executável (auto-instalação)",
                  "alto", 8, ("dropper", "script", "persistence"),
                  _match_fn=_r_chmod_plus_x),

    HeuristicRule("H021", "Arquivo Oculto Executável",
                  "Arquivo com nome começando por '.' e bit de execução",
                  "médio", 5, ("evasion", "hidden"),
                  _match_fn=_r_hidden_executable),

    HeuristicRule("H022", "ELF Sem Extensão Fora do Padrão",
                  "Binário ELF sem extensão em diretório não-padrão",
                  "médio", 4, ("binary", "evasion"),
                  _match_fn=_r_no_extension_elf),

    HeuristicRule("H023", "Exfiltração de Segredo/Wallet",
                  "Leitura de chave/segredo (própria, de wallet ou de servidor: .env, "
                  "credenciais, /etc/shadow) + upload de rede",
                  "crítico", 9, ("crypto", "exfiltration", "credential"),
                  _match_fn=_r_secret_exfiltration),

    HeuristicRule("H024", "Config de Cryptominer",
                  "Carteira crypto + pool stratum/opção de minerador no mesmo arquivo",
                  "crítico", 9, ("crypto", "miner", "config"),
                  _match_fn=_r_miner_config),
]

# Regras rodadas no auto-scan em tempo real de arquivos de config
# (.json/.yaml/...). Ver comentário de _RE_MINER_HINT.
CONFIG_AUTOSCAN_RULES: frozenset[str] = frozenset({"H024"})

# Indexado por rule_id para lookup rápido
RULES_BY_ID: dict[str, HeuristicRule] = {r.rule_id: r for r in ALL_RULES}

# RULES_BY_ID built above covers H022
