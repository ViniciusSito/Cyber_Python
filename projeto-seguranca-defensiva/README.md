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
- [4. Análise conceitual: monitoramento de entrada e detecção](#4-análise-conceitual-monitoramento-de-entrada-e-detecção)
  - [4.1 Como o sistema operacional processa o teclado](#41-como-o-sistema-operacional-processa-o-teclado)
  - [4.2 Pontos de observação e por que interessam à detecção](#42-pontos-de-observação-e-por-que-interessam-à-detecção)
  - [4.3 Monitoramento legítimo x malicioso](#43-monitoramento-legítimo-x-malicioso)
  - [4.4 IoCs e sinais comportamentais usados por antivírus e EDR](#44-iocs-e-sinais-comportamentais-usados-por-antivírus-e-edr)
- [5. Controles preventivos e detectivos](#5-controles-preventivos-e-detectivos)
  - [5.1 Visão geral](#51-visão-geral)
  - [5.2 EDR e antivírus](#52-edr-e-antivírus)
  - [5.3 Firewall e segmentação de rede](#53-firewall-e-segmentação-de-rede)
  - [5.4 Sandboxing](#54-sandboxing)
  - [5.5 Princípio do menor privilégio](#55-princípio-do-menor-privilégio)
  - [5.6 Autenticação multifator (MFA)](#56-autenticação-multifator-mfa)
  - [5.7 Conscientização contra engenharia social](#57-conscientização-contra-engenharia-social)
  - [5.8 Backups imutáveis e resposta a incidentes](#58-backups-imutáveis-e-resposta-a-incidentes)
- [6. Referências](#6-referências)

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

---

## 4. Análise conceitual: monitoramento de entrada e detecção

> Seção **somente teórica**. Não há (e não haverá) código de captura de teclado neste repositório. O objetivo é entender o caminho do dado para saber **onde e como detectar** abusos, na mesma linha da técnica [T1056.001 (Input Capture: Keylogging)](https://attack.mitre.org/techniques/T1056/001/) do MITRE ATT&CK.

### 4.1 Como o sistema operacional processa o teclado

```mermaid
flowchart TD
    tecla["Tecla pressionada: scancode"] --> portDriver["Driver de porta: kbdhid.sys (USB) ou i8042prt.sys (PS/2)"]
    portDriver --> filtros["Drivers de filtro opcionais"]
    filtros --> classe["Driver de classe: kbdclass.sys"]
    classe --> rit["Raw Input Thread (win32k)"]
    rit --> hooksLL["Hooks de baixo nível registrados são notificados"]
    hooksLL --> fila["Fila de mensagens da thread com a janela em foco"]
    fila --> app["Aplicativo: WM_KEYDOWN, WM_KEYUP e WM_CHAR"]
```

**Windows**

1. O teclado envia um *scancode* (relatório HID no USB ou byte na porta PS/2).
2. O driver de porta entrega o evento ao driver de classe `kbdclass.sys`. Drivers de filtro podem se encaixar nessa pilha, o que é legítimo para remapeamento de teclas e alguns produtos de segurança, mas exige privilégio de kernel.
3. A *Raw Input Thread* (RIT), no subsistema `win32k`, converte o scancode em *virtual-key code* e decide a qual fila de mensagens entregá-lo: a da thread dona da janela em foco.
4. Antes de o evento entrar na fila da thread, os hooks de teclado de baixo nível registrados na mesma área de trabalho (*desktop*) são notificados.
5. O aplicativo recebe `WM_KEYDOWN`/`WM_KEYUP`, e `TranslateMessage` gera `WM_CHAR` com o caractere final, já considerando o layout (ABNT2, US etc.).

Barreiras nativas importantes:

- **UIPI (User Interface Privilege Isolation)**: dentro do [Mandatory Integrity Control](https://learn.microsoft.com/windows/win32/secauthz/mandatory-integrity-control), impede que um processo de integridade menor envie mensagens ou injete hooks em processos de integridade maior.
- **Secure Desktop**: o prompt do UAC e a tela de Ctrl+Alt+Del rodam em uma área de trabalho separada, fora do alcance dos hooks da área de trabalho do usuário.
- **Isolamento de sessão e de desktop**: hooks globais alcançam apenas a área de trabalho e a sessão interativa em que o processo roda.

**Linux**

- O subsistema `input` do kernel expõe eventos em `/dev/input/event*` (evdev). Ler esses arquivos exige root ou pertencer ao grupo `input`. Esse acesso é, portanto, um sinal relevante.
- No **X11**, qualquer cliente conectado ao servidor gráfico consegue observar a entrada global, uma fraqueza histórica de projeto.
- No **Wayland**, o compositor entrega eventos só ao cliente em foco. O isolamento é nativo, e a captura global depende de portais com consentimento.

**macOS**

- Interceptar eventos (*event taps*) exige a permissão **Monitoramento de Entrada** ou **Acessibilidade**, concedida pelo usuário via TCC (Transparency, Consent and Control) em Ajustes do Sistema.
- Campos de senha ativam o *Secure Input*, que bloqueia a observação por outros processos enquanto o campo está em foco.

**Mobile**: no Android, os *Accessibility Services* (feitos para leitores de tela) são o vetor mais abusado por trojans bancários, por isso o sistema exige ativação manual e exibe alertas.

### 4.2 Pontos de observação e por que interessam à detecção

Os mesmos mecanismos atendem software legítimo e malicioso. A tabela lista o que **defensores monitoram**, sem detalhes de implementação:

| Mecanismo (Windows) | Uso legítimo comum | Por que interessa à detecção |
| --- | --- | --- |
| Hook global de baixo nível (`SetWindowsHookEx` com `WH_KEYBOARD_LL`) | atalhos globais, gravadores de macro, acessibilidade | API clássica de keyloggers; EDRs registram quem instala hooks globais e se o processo tem janela visível |
| Consulta repetida do estado das teclas (`GetAsyncKeyState`) | jogos e apps que verificam teclas modificadoras | consulta em laço de alta frequência por processo em segundo plano é anômala |
| Raw Input com recebimento em segundo plano (`RegisterRawInputDevices` com `RIDEV_INPUTSINK`) | jogos, periféricos especiais | receber entrada sem foco, vindo de processo sem interface, é suspeito |
| Driver de filtro de teclado | remapeamento, produtos corporativos | exige kernel; driver sem assinatura ou vulnerável (BYOVD) é alerta grave |
| Extensões e scripts no navegador | gerenciadores de senha, autocompletar | extensão com permissão de "ler e alterar dados em todos os sites" pode capturar formulários (*form grabbing*) |
| Interceptação de APIs de credenciais ([T1056.004](https://attack.mitre.org/techniques/T1056/004/)) | raramente legítima fora de produtos de segurança | injeção em processos de login ou do navegador para ler senhas antes da cifragem TLS |

### 4.3 Monitoramento legítimo x malicioso

A diferença raramente está na API, e sim no **contexto**: consentimento, transparência, finalidade e destino dos dados.

| Critério | Ferramenta legítima | Ferramenta maliciosa |
| --- | --- | --- |
| Consentimento | usuário informado; política corporativa escrita; base legal (LGPD) | oculta do usuário |
| Implantação | MDM, GPO ou instalador padrão, por equipe autorizada | anexo de phishing, *loader*, *crack* de software |
| Origem do binário | assinado por fornecedor conhecido, em `Program Files` | sem assinatura ou com certificado roubado, em `%APPDATA%`/`%TEMP%` |
| Visibilidade | aparece em Aplicativos instalados, tem ícone e documentação | sem janela, nome imitando processo do sistema (ex.: `svch0st.exe`) |
| Escopo da coleta | mínimo necessário (ex.: só aplicativos corporativos) | tudo, inclusive senhas, mensagens e área de transferência |
| Destino dos dados | servidor corporativo documentado, com retenção definida | servidor de comando e controle (C2), webhook, bot de mensageiro ou e-mail descartável |
| Persistência | serviço documentado, removível pelo desinstalador | chave Run, tarefa agendada ou injeção em outro processo, feitas de forma furtiva |
| Proteção | integra-se ao EDR, que o reconhece por assinatura e exceção documentada | tenta desativar ou contornar o antivírus |

### 4.4 IoCs e sinais comportamentais usados por antivírus e EDR

**IoC x IoA.** *Indicadores de comprometimento* (IoCs) são artefatos: hash, domínio, IP, caminho, chave de registro. *Indicadores de ataque* (IoAs) são comportamentos. Pela [Pirâmide da Dor](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html), trocar um hash custa quase nada ao atacante, enquanto mudar o comportamento (TTPs) custa caro. Por isso os EDRs modernos priorizam comportamento.

**Sinais estáticos (antes da execução)**

- Tabela de importações que combina APIs de hook ou consulta de teclado com APIs de rede, área de transferência e captura de tela.
- Seções com entropia alta (empacotadores, ofuscação, [T1027](https://attack.mitre.org/techniques/T1027/)).
- Strings típicas de registro de teclas (nomes como `[ENTER]`, `[BACKSPACE]`) e de títulos de janela.
- Ausência de assinatura digital ou assinatura revogada; regras YARA de famílias conhecidas.

**Sinais comportamentais (em execução)**

- Processo **sem janela visível** instalando hook global de teclado.
- Escrita periódica de pequenos arquivos em pasta gravável pelo usuário (`%APPDATA%`, `%TEMP%`).
- Persistência criada logo após a primeira execução: chave Run ([T1547.001](https://attack.mitre.org/techniques/T1547/001/)) ou tarefa agendada ([T1053.005](https://attack.mitre.org/techniques/T1053/005/)).
- Injeção em processos de navegador ou de login ([T1055](https://attack.mitre.org/techniques/T1055/)).
- Conexões periódicas e regulares (*beaconing*) para domínio recém-registrado, IP sem reputação ou serviço web usado como canal de exfiltração ([T1041](https://attack.mitre.org/techniques/T1041/), [T1567](https://attack.mitre.org/techniques/T1567/)).
- Nome ou caminho imitando componentes do sistema ([T1036](https://attack.mitre.org/techniques/T1036/)).
- Árvore de processos incomum: documento do Office ou script abrindo um executável recém-gravado.

**Fontes de telemetria**

| Fonte | Eventos úteis |
| --- | --- |
| [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) | 1 criação de processo, 3 conexão de rede, 7 DLL carregada, 8 `CreateRemoteThread`, 10 acesso a processo, 11 arquivo criado, 13 valor de registro definido |
| Log de Segurança do Windows | 4688 criação de processo (com linha de comando), 4698 tarefa agendada criada |
| ETW e AMSI | telemetria de kernel/usuário consumida pelo EDR; inspeção de scripts (PowerShell, VBA) antes da execução |
| EDR | correlação de tudo acima na árvore de processos, com resposta automática (isolar host, encerrar processo) |

**Exemplo ilustrativo de regra de detecção** ([formato Sigma](https://github.com/SigmaHQ/sigma)): persistência em chave Run apontando para pasta gravável pelo usuário, um padrão comum em keyloggers e *stealers*.

```yaml
title: Persistência em chave Run apontando para pasta gravável pelo usuário
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  chave_run:
    TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run'
  caminho_suspeito:
    Details|contains:
      - '\AppData\Roaming\'
      - '\AppData\Local\Temp\'
  condition: chave_run and caminho_suspeito
falsepositives:
  - Aplicativos legítimos instalados por usuário (ex.: alguns comunicadores)
level: medium
```

Uma regra isolada gera falsos positivos; o valor está na **correlação** (ex.: Run key + processo sem janela + hook global + beaconing no mesmo processo).

---

## 5. Controles preventivos e detectivos

### 5.1 Visão geral

Nenhum controle isolado basta: a estratégia é **defesa em profundidade**, em que cada camada cobre a falha da anterior. Controles **preventivos** reduzem a chance de a ameaça agir; controles **detectivos** reduzem o tempo até alguém perceber; controles **corretivos** reduzem o impacto. A tabela mapeia cada controle às funções do [NIST CSF 2.0](https://www.nist.gov/cyberframework) e às duas ameaças estudadas aqui.

| Controle | Tipo | Função NIST CSF 2.0 | Contra sequestro de dados | Contra captura de teclado |
| --- | --- | --- | --- | --- |
| EDR / antivírus | preventivo e detectivo | Proteger, Detectar, Responder | bloqueia cifragem em massa e apagamento de cópias de sombra | detecta hook global por processo oculto |
| Firewall e segmentação | preventivo | Proteger | limita o movimento lateral até servidores e backups | filtragem de saída corta a exfiltração |
| Sandboxing | preventivo e detectivo | Proteger, Detectar | detona anexos antes de chegarem ao usuário | revela comportamento antes da execução real |
| Menor privilégio | preventivo | Proteger | sem admin, não há como apagar cópias de sombra nem instalar serviços | sem admin, não há driver de filtro nem injeção em processos elevados |
| MFA resistente a phishing | preventivo | Proteger | dificulta o acesso inicial via credencial vazada | senha capturada deixa de bastar |
| Conscientização | preventivo e detectivo | Governar, Proteger | menos cliques em anexos maliciosos | usuários reportam comportamento estranho |
| Backups imutáveis | corretivo | Recuperar | restaura sem negociar com o atacante | não se aplica |
| SIEM e centralização de logs | detectivo | Detectar | correlaciona sinais espalhados entre hosts | correlaciona Run key, hook e beaconing |

### 5.2 EDR e antivírus

- **Antivírus tradicional** compara assinaturas (hashes, padrões, regras YARA): eficiente contra ameaças conhecidas, frágil contra variantes novas.
- **EDR (Endpoint Detection and Response)** registra telemetria contínua (processos, rede, registro, arquivos), detecta por comportamento e permite **responder**: isolar o host da rede, encerrar a árvore de processos e coletar evidências.
- **Proteção contra adulteração** (*tamper protection*): impede que um processo, mesmo como administrador, desligue o agente.
- **Regras de redução da superfície de ataque** ([ASR, no Microsoft Defender](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference)): bloqueiam, por exemplo, processos filhos do Office e executáveis vindos de e-mail.
- **Acesso controlado a pastas** ([Controlled Folder Access](https://learn.microsoft.com/defender-endpoint/controlled-folders)): só aplicativos confiáveis podem alterar pastas protegidas, uma barreira direta contra cifragem em massa.
- **Arquivos-isca** (*canary files*): qualquer alteração neles dispara alerta imediato.

### 5.3 Firewall e segmentação de rede

- **Negar por padrão** conexões de entrada e expor serviços administrativos (RDP, SSH, SMB) só por VPN com MFA ou bastion.
- **Filtrar a saída** (*egress filtering*) com proxy e filtragem de DNS: um keylogger que não alcança seu servidor de comando e controle não exfiltra nada.
- **Segmentar** por função (estações, servidores, backup, OT/IoT) em VLANs com regras entre elas. Estações de trabalho raramente precisam falar SMB ou RDP umas com as outras.
- **Isolar a rede de backup**: o servidor de backup não deve ser alcançável a partir das estações.
- **Zero Trust** ([NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final)): cada acesso é autenticado e autorizado com base em identidade, dispositivo e contexto, não pela localização na rede.

### 5.4 Sandboxing

- **Detonação de anexos e links**: gateways de e-mail executam arquivos suspeitos em ambiente controlado e observam o comportamento antes de entregá-los.
- **Isolamento de aplicativos**: navegadores e leitores de PDF rodam abas e documentos em processos de baixo privilégio.
- **Ambientes de análise**: [Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/) e máquinas virtuais com snapshots permitem analisar artefatos sem risco ao host. É o ambiente recomendado até para este laboratório.
- **Limitação**: malwares evasivos tentam detectar a sandbox e esperar. Por isso a sandbox complementa o EDR, não o substitui.

### 5.5 Princípio do menor privilégio

- Usuários do dia a dia **sem administrador local**; contas administrativas separadas e usadas só quando necessário (*tiering*).
- Senha de administrador local única por máquina e rotacionada automaticamente ([Windows LAPS](https://learn.microsoft.com/windows-server/identity/laps/laps-overview)), o que impede o reaproveitamento lateral de uma mesma senha.
- Acesso privilegiado **sob demanda e com prazo** (*Just-in-Time* / *Just Enough Administration*).
- **Lista de aplicativos permitidos** (App Control for Business/WDAC ou AppLocker): binários fora da lista, como um executável em `%APPDATA%`, simplesmente não rodam.
- **UAC** ativo e *Secure Desktop* habilitado para os prompts de elevação.
- Contas de serviço com permissões mínimas e sem login interativo.

### 5.6 Autenticação multifator (MFA)

- MFA faz com que uma senha capturada (por keylogger, phishing ou vazamento) **não seja suficiente** para entrar.
- Os fatores não são equivalentes: SMS e códigos de uso único podem ser interceptados ou repassados por páginas falsas. Notificações *push* sofrem com ataques de fadiga, mitigados com correspondência de número.
- **Prefira MFA resistente a phishing**: chaves de segurança FIDO2 e [passkeys](https://fidoalliance.org/passkeys/) vinculam a autenticação ao domínio legítimo e não expõem segredo digitável.
- Combine com **acesso condicional**: dispositivo gerenciado, localização e risco da sessão.
- Gerenciadores de senha com preenchimento automático reduzem a digitação de senhas e recusam preencher em domínios falsos.

### 5.7 Conscientização contra engenharia social

- **Simulações de phishing** periódicas e educativas, sem caráter punitivo; a métrica principal é a **taxa de reporte**, não só a de clique.
- **Botão de reporte** no cliente de e-mail, com retorno rápido do time de segurança.
- **Verificação por canal alternativo** para pedidos de pagamento, troca de dados bancários ou redefinição de MFA (golpes de BEC, *vishing* e falso suporte técnico).
- Treinamento contextual sobre *pretexting*, QR codes maliciosos (*quishing*), anexos com macro e "atualizações" falsas de navegador.
- Cultura de "na dúvida, reporte": o usuário vira um sensor de detecção, não o elo fraco.

### 5.8 Backups imutáveis e resposta a incidentes

- Aplicar a regra **3-2-1-1-0** e a imutabilidade descritas em [3.7](#37-do-laboratório-ao-incidente-real).
- Manter um **plano de resposta a incidentes** testado ([NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)): quem decide, como isolar, como comunicar (incluindo a ANPD, quando houver dados pessoais) e como restaurar.
- Fazer **exercícios de mesa** (*tabletop*) simulando um cenário de sequestro de dados como o deste laboratório.
- Seguir o checklist do [#StopRansomware Guide da CISA](https://www.cisa.gov/stopransomware/ransomware-guide) para prevenção e resposta.

---

## 6. Referências

**Criptografia**

- [Especificação do formato Fernet](https://github.com/fernet/spec/blob/master/Spec.md)
- [Documentação do Fernet na biblioteca `cryptography`](https://cryptography.io/en/latest/fernet/)

**Entrada de teclado e isolamento no Windows**

- [Microsoft: About Keyboard Input](https://learn.microsoft.com/windows/win32/inputdev/about-keyboard-input)
- [Microsoft: About Hooks](https://learn.microsoft.com/windows/win32/winmsg/about-hooks)
- [Microsoft: Mandatory Integrity Control](https://learn.microsoft.com/windows/win32/secauthz/mandatory-integrity-control)

**Detecção e inteligência de ameaças**

- [MITRE ATT&CK: T1056.001 Keylogging](https://attack.mitre.org/techniques/T1056/001/), [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/), [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
- [Sysmon (Sysinternals)](https://learn.microsoft.com/sysinternals/downloads/sysmon)
- [Projeto Sigma](https://github.com/SigmaHQ/sigma)
- [David Bianco: The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)

**Frameworks e guias**

- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [NIST SP 800-61r3: Incident Response Recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [CISA: #StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide)

**Legislação brasileira**

- [Lei 12.737/2012 (crimes informáticos)](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm)
- [Lei 13.709/2018 (LGPD)](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
