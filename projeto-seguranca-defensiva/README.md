# Laboratório de Segurança Defensiva com Python

Repositório educacional de **Blue Team** que reúne três frentes:

1. **Criptografia simétrica aplicada**: um laboratório com Fernet (biblioteca `cryptography`) que só funciona dentro de `./sandbox_teste/` e só com arquivos fictícios.
2. **Análise comportamental de ameaças**: estudo conceitual de como o sistema operacional processa o teclado, como ferramentas de monitoramento legítimas e maliciosas se diferenciam e quais sinais os EDRs usam para detectá-las.
3. **Defesa e mitigação**: controles preventivos e detectivos que quebram essas ameaças na prática.

## Sumário

- [1. Aviso ético e escopo](#1-aviso-ético-e-escopo)
- [2. Estrutura do repositório](#2-estrutura-do-repositório)
- [3. Laboratório de criptografia simétrica (Fernet)](#3-laboratório-de-criptografia-simétrica-fernet)
  - [3.1 Instalação](#31-instalação)
  - [3.2 Comandos](#32-comandos)
  - [3.3 O que acontece no fluxo completo](#33-o-que-acontece-no-fluxo-completo)
  - [3.4 Anatomia do Fernet](#34-anatomia-do-fernet)
  - [3.5 Travas de segurança](#35-travas-de-segurança)
  - [3.6 Capturas de tela](#36-capturas-de-tela)
  - [3.7 Do laboratório ao incidente real](#37-do-laboratório-ao-incidente-real)

---

## 1. Aviso ético e escopo

Este projeto tem **finalidade exclusivamente educacional e defensiva**.

- O script roda apenas na pasta local `./sandbox_teste/`, sobre arquivos `.txt` inventados que trazem um marcador obrigatório na primeira linha.
- Os arquivos originais **nunca são alterados nem apagados**: o laboratório trabalha com cópias.
- O repositório **não contém** código de captura de teclado, persistência, propagação, comunicação de rede, exfiltração, evasão de antivírus ou pedido de resgate. A parte sobre monitoramento de entrada é **somente teórica**, voltada à detecção.
- Testar técnicas ofensivas em sistemas de terceiros sem autorização por escrito é crime no Brasil (art. 154-A do Código Penal, incluído pela [Lei 12.737/2012](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm)), e o tratamento de dados pessoais segue a [LGPD](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm).

> Boa prática: mesmo com as travas, rode laboratórios de segurança em uma máquina virtual ou no Windows Sandbox, com snapshot antes de começar.

---

## 2. Estrutura do repositório

```
projeto-seguranca-defensiva/
├── README.md                         <- este documento
├── requirements.txt                  <- dependência única: cryptography
├── .gitignore                        <- ignora .venv e artefatos gerados no sandbox
├── sandbox_teste/
│   ├── exemplo.txt                   <- arquivo fictício (com marcador)
│   └── segundo_exemplo.txt           <- segundo arquivo, mostra processamento em lote
├── scripts/
│   └── lab_criptografia_sandbox.py   <- laboratório Fernet com travas
└── images/                           <- capturas de tela da execução
```

Arquivos gerados pelo script (todos dentro de `sandbox_teste/` e ignorados pelo git):

| Arquivo | Conteúdo |
| --- | --- |
| `*.txt.enc` | token Fernet (cópia cifrada do original) |
| `*.restaurado.txt` | resultado da decifragem, comparado com o original via SHA-256 |
| `chave_lab.key` | chave didática de 32 bytes em base64url |
| `AVISO_SIMULACAO.txt` | explicação sobre incidentes de indisponibilidade e backups imutáveis |

---

## 3. Laboratório de criptografia simétrica (Fernet)

### 3.1 Instalação

Requisitos: Python 3.10 ou superior (testado com Python 3.12 e `cryptography` 51).

```powershell
# Windows (PowerShell), a partir da pasta projeto-seguranca-defensiva/
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3.2 Comandos

```powershell
python scripts/lab_criptografia_sandbox.py demo          # fluxo completo (recomendado)
python scripts/lab_criptografia_sandbox.py cifrar        # só gera as cópias .enc
python scripts/lab_criptografia_sandbox.py decifrar      # só gera os .restaurado.txt e confere SHA-256
python scripts/lab_criptografia_sandbox.py testar-trava  # mostra caminhos perigosos sendo recusados
python scripts/lab_criptografia_sandbox.py limpar        # remove apenas os artefatos gerados
```

Repare que **nenhum comando aceita um caminho como argumento**: o alvo é fixo no código. Códigos de saída: `0` sucesso, `1` falha de execução, `2` trava de segurança acionada.

### 3.3 O que acontece no fluxo completo

```mermaid
flowchart LR
    validar["Travas: garantir_sandbox e validar_caminho"] --> chave[Gerar chave Fernet]
    chave --> cifrar["Cifrar cópias para .enc"]
    cifrar --> anatomia["Exibir anatomia do token"]
    anatomia --> decifrar["Decifrar para .restaurado.txt"]
    decifrar --> hash["Comparar SHA-256"]
    hash --> adulterar["Adulterar 1 bit: InvalidToken"]
    adulterar --> aviso["Gerar AVISO_SIMULACAO.txt"]
```

1. **Travas**: confirma que `sandbox_teste/` existe, é uma pasta real (não um link) e está ao lado de `scripts/`.
2. **Chave**: `Fernet.generate_key()` gera 32 bytes aleatórios do gerador criptográfico do sistema operacional.
3. **Cifragem**: cada `.txt` aprovado vira um `.txt.enc`. O mesmo arquivo cifrado duas vezes gera tokens diferentes, porque o IV e o timestamp mudam.
4. **Decifragem**: com a mesma chave, os tokens voltam a ser texto em `.restaurado.txt`.
5. **Integridade**: o SHA-256 do restaurado é igual ao do original, bit a bit. Isso prova a reversibilidade.
6. **Adulteração**: inverter 1 bit do token (só em memória) ou usar outra chave resulta em `InvalidToken`. O Fernet não devolve dados corrompidos em silêncio.
7. **Aviso**: gera `AVISO_SIMULACAO.txt`, que liga o experimento aos incidentes reais (ver [3.7](#37-do-laboratório-ao-incidente-real)).

### 3.4 Anatomia do Fernet

A chave Fernet tem 32 bytes: os 16 primeiros são a **chave de assinatura** (HMAC-SHA256) e os 16 últimos, a **chave de cifragem** (AES-128). O token produzido tem o formato `base64url(versão | timestamp | IV | texto cifrado | HMAC)`:

| Campo | Tamanho | Papel |
| --- | --- | --- |
| Versão | 1 byte | sempre `0x80` |
| Timestamp | 8 bytes | segundos desde 1970 (big-endian); permite recusar tokens antigos com `ttl` |
| IV | 16 bytes | aleatório; garante que textos iguais gerem tokens diferentes |
| Texto cifrado | múltiplo de 16 bytes | AES-128 em modo CBC com padding PKCS7 |
| HMAC | 32 bytes | HMAC-SHA256 sobre todos os campos anteriores |

O modo CBC encadeia cada bloco de 16 bytes com o anterior ($P_i$ é o bloco de texto claro e $C_i$ o bloco cifrado):

```math
C_0 = IV, \qquad C_i = E_{K_{cif}}(P_i \oplus C_{i-1})
```

```math
P_i = D_{K_{cif}}(C_i) \oplus C_{i-1}
```

E a autenticação segue o padrão *encrypt-then-MAC*:

```math
tag = \mathrm{HMAC\text{-}SHA256}\left(K_{ass},\ \mathtt{0x80} \,\|\, ts \,\|\, IV \,\|\, C\right)
```

Na decifragem, o Fernet **recalcula e compara o HMAC antes de decifrar**. Por isso, 1 bit alterado em qualquer campo invalida o token inteiro.

### 3.5 Travas de segurança

| Trava | Como funciona | O que impede |
| --- | --- | --- |
| Alvo fixo | `sandbox_teste/` é derivado de `__file__`; não há argumento de caminho | reaproveitar o script contra outra pasta |
| Checagem léxica primeiro | `os.path.abspath` normaliza `..` e exige que o arquivo esteja no primeiro nível do sandbox, antes de qualquer acesso ao disco | path traversal (`..\README.md`) e caminhos absolutos externos |
| Sem links nem junções | `is_symlink()`/`is_junction()` e confirmação do caminho real com `resolve()` | redirecionar o "sandbox" para Documentos via link |
| Sem recursão | apenas `glob("*.txt")` no primeiro nível | atingir subpastas |
| Lista de extensões permitidas | entrada: `.txt` e `.enc`; saída: `.enc`, `.txt`, `.key` | processar planilhas, executáveis etc. |
| Marcador obrigatório | a primeira linha precisa ser `[ARQUIVO FICTICIO - LAB SEGURANCA DEFENSIVA]` | cifrar um arquivo real que parou na pasta por engano |
| Disjuntor | arquivos de até 64 KB e no máximo 20 arquivos | processamento em massa se a pasta for trocada |
| Não destrutivo | gera cópias `.enc`/`.restaurado.txt`; `limpar` só remove artefatos gerados | perda dos originais |
| Sem rede | nenhum módulo de rede é importado | qualquer envio de dados para fora |

### 3.6 Capturas de tela

**Fluxo completo (`demo`)**: chave, anatomia do token, SHA-256 idênticos e `InvalidToken` na adulteração.

![Execução do subcomando demo](images/01_demo_cifragem.png)

**Conteúdo do sandbox após a execução**: originais intactos, cópia cifrada ilegível e o aviso gerado.

![Arquivos do sandbox_teste após a demo](images/02_pasta_sandbox.png)

**Teste das travas (`testar-trava`)**: seis caminhos perigosos bloqueados e só o arquivo fictício aceito.

![Execução do subcomando testar-trava](images/03_trava_seguranca.png)

### 3.7 Do laboratório ao incidente real

O laboratório mostra a matemática; um ataque de sequestro de dados (ransomware) usa a mesma matemática com três diferenças decisivas:

| Neste laboratório | Em um incidente real |
| --- | --- |
| A chave fica ao lado dos dados, de propósito | A chave (ou a chave privada que a protege) fica só com o atacante |
| Os originais continuam intactos | Os originais são sobrescritos ou apagados |
| Backups e cópias de sombra não são tocados | Cópias de sombra e backups em rede são apagados antes ([T1490](https://attack.mitre.org/techniques/T1490/)) |

A cifragem em si ([T1486](https://attack.mitre.org/techniques/T1486/)) é a última etapa: antes dela houve acesso inicial, escalada de privilégio e movimento lateral, e é nessas etapas que a defesa tem mais chances (ver [seção 5](#5-controles-preventivos-e-detectivos)).

**Por que backups imutáveis resolvem a indisponibilidade:** o teste de "chave errada" mostra que, sem a chave, os dados cifrados são irrecuperáveis. A saída, então, é **não precisar da chave**: restaurar de uma cópia que o atacante não conseguiu alterar.

- **Imutabilidade (WORM / Object Lock em modo compliance)**: nem um administrador comprometido consegue apagar a cópia antes do fim da retenção.
- **Regra 3-2-1-1-0**: 3 cópias, 2 mídias, 1 fora do local, 1 offline ou imutável, 0 erros nos testes de restauração.
- **Credenciais isoladas**: o console de backup não usa contas do domínio de produção e exige MFA.
- **Restauração testada**: RTO e RPO medidos em exercício, não estimados.

Backup recupera a **disponibilidade**, mas não desfaz um vazamento. Como muitos grupos copiam os dados antes de cifrar (dupla extorsão), a confidencialidade depende de outros controles: segmentação, filtragem de saída, DLP e criptografia em repouso.

**Sinais de cifragem em massa que um EDR observa:** muitas escritas seguidas de renomeação em pouco tempo; arquivos com entropia próxima de 8 bits/byte substituindo documentos; execução de `vssadmin delete shadows`, `wbadmin delete catalog` ou `bcdedit /set recoveryenabled no`; alteração de arquivos-isca (*honeyfiles/canary files*) espalhados em compartilhamentos.
