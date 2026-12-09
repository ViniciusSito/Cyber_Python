"""
Laboratório de criptografia simétrica (Fernet) restrito a ./sandbox_teste/.

Objetivo didático: mostrar, passo a passo, que a cifragem simétrica é
reversível apenas com a chave correta e que o Fernet detecta adulteração
(HMAC-SHA256). Serve de base para discutir, no README, como incidentes de
indisponibilidade de dados acontecem e por que backups imutáveis importam.

Garantias de segurança deste script (decisões de projeto, não acidentes):
  - O diretório-alvo é FIXO no código (../sandbox_teste a partir deste arquivo).
    Não existe argumento de linha de comando para apontar outra pasta.
  - Só processa o primeiro nível da pasta (sem recursão), arquivos pequenos,
    com extensão permitida e com o MARCADOR de arquivo fictício na 1ª linha.
  - Nunca altera nem apaga os originais: gera cópias .enc e .restaurado.txt.
  - Não usa rede, não persiste no sistema e não toca nada fora do sandbox.

Uso (a partir da pasta projeto-seguranca-defensiva/):
    python scripts/lab_criptografia_sandbox.py demo
    python scripts/lab_criptografia_sandbox.py cifrar
    python scripts/lab_criptografia_sandbox.py decifrar
    python scripts/lab_criptografia_sandbox.py testar-trava
    python scripts/lab_criptografia_sandbox.py limpar
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # mensagem amigável para quem esqueceu de ativar a .venv
    sys.exit(
        "Dependência ausente: instale com 'pip install -r requirements.txt' "
        "(de preferência dentro da .venv do projeto)."
    )


# ---------------------------------------------------------------------------
# Configuração das travas
# ---------------------------------------------------------------------------

# O alvo é derivado da localização do próprio script, e não do diretório de
# trabalho (cwd): assim, rodar o script de outra pasta não muda o alvo.
RAIZ_PROJETO = Path(__file__).resolve().parent.parent
NOME_SANDBOX = "sandbox_teste"
SANDBOX_ESPERADO = RAIZ_PROJETO / NOME_SANDBOX

# Todo arquivo de entrada precisa começar com esta linha. Um arquivo real do
# usuário que por engano parasse no sandbox não teria o marcador e seria ignorado.
MARCADOR = "[ARQUIVO FICTICIO - LAB SEGURANCA DEFENSIVA]"

# Limites de "disjuntor": se o sandbox de repente tiver arquivos grandes ou
# muitos arquivos, algo está errado (pasta trocada, cópia acidental) e o
# script prefere parar a processar em massa.
TAMANHO_MAXIMO_BYTES = 64 * 1024
LIMITE_ARQUIVOS = 20

SUFIXO_CIFRADO = ".enc"
SUFIXO_RESTAURADO = ".restaurado.txt"
ARQUIVO_CHAVE = "chave_lab.key"
ARQUIVO_AVISO = "AVISO_SIMULACAO.txt"

EXTENSOES_ENTRADA = {".txt", ".enc"}
EXTENSOES_GERADAS = {".enc", ".txt", ".key"}

LINHA = "=" * 72


class TravaSeguranca(Exception):
    """Levantada sempre que um caminho ou estado viola as regras do sandbox."""


# ---------------------------------------------------------------------------
# Travas de segurança
# ---------------------------------------------------------------------------

def _eh_link_ou_juncao(caminho: Path) -> bool:
    # No Windows, junções (mklink /J) não são detectadas por is_symlink();
    # is_junction() existe a partir do Python 3.12.
    eh_juncao = getattr(caminho, "is_junction", lambda: False)()
    return caminho.is_symlink() or eh_juncao


def garantir_sandbox() -> Path:
    """Confirma que o sandbox existe, é uma pasta real e está onde deveria."""
    if not SANDBOX_ESPERADO.exists():
        raise TravaSeguranca(f"pasta {NOME_SANDBOX}/ não encontrada em {RAIZ_PROJETO}")
    if _eh_link_ou_juncao(SANDBOX_ESPERADO):
        # Um link poderia redirecionar o "sandbox" para Documentos, por exemplo.
        raise TravaSeguranca(f"{NOME_SANDBOX}/ é um link/junção; recusado")
    if not SANDBOX_ESPERADO.is_dir():
        raise TravaSeguranca(f"{NOME_SANDBOX} não é uma pasta")

    real = SANDBOX_ESPERADO.resolve(strict=True)
    if real.name != NOME_SANDBOX or real.parent != RAIZ_PROJETO:
        raise TravaSeguranca(f"sandbox resolvido para local inesperado: {real}")
    return real


def _checar_localizacao(caminho: Path, sandbox: Path) -> Path:
    """
    Checagem puramente léxica (não toca o disco): normaliza '..' e exige que o
    arquivo esteja exatamente no primeiro nível do sandbox. É a primeira
    barreira, então caminhos externos são recusados antes de qualquer acesso.
    """
    absoluto = Path(os.path.abspath(caminho))
    if absoluto.parent != sandbox:
        raise TravaSeguranca(f"fora do primeiro nível de {NOME_SANDBOX}/")
    return absoluto


def validar_caminho(caminho: Path, sandbox: Path, extensoes: set[str] = EXTENSOES_ENTRADA) -> Path:
    """Valida um arquivo que será LIDO. Retorna o caminho absoluto aprovado."""
    absoluto = _checar_localizacao(caminho, sandbox)

    if absoluto.suffix.lower() not in extensoes:
        raise TravaSeguranca(f"extensão '{absoluto.suffix or '(nenhuma)'}' não permitida")
    if _eh_link_ou_juncao(absoluto):
        raise TravaSeguranca("links simbólicos não são seguidos")
    if not absoluto.is_file():
        raise TravaSeguranca("não existe ou não é um arquivo regular")
    # Segunda checagem, agora no disco: o destino real também precisa estar no sandbox.
    if absoluto.resolve(strict=True).parent != sandbox:
        raise TravaSeguranca("caminho real aponta para fora do sandbox")
    if absoluto.stat().st_size > TAMANHO_MAXIMO_BYTES:
        raise TravaSeguranca(f"arquivo maior que {TAMANHO_MAXIMO_BYTES // 1024} KB")
    return absoluto


def validar_destino(caminho: Path, sandbox: Path) -> Path:
    """Valida um arquivo que será ESCRITO ou removido pelo próprio laboratório."""
    absoluto = _checar_localizacao(caminho, sandbox)
    if absoluto.suffix.lower() not in EXTENSOES_GERADAS:
        raise TravaSeguranca(f"extensão '{absoluto.suffix}' não pode ser gerada")
    if absoluto.exists() and (_eh_link_ou_juncao(absoluto) or not absoluto.is_file()):
        raise TravaSeguranca("destino existente não é um arquivo regular")
    return absoluto


def exigir_marcador(caminho: Path) -> None:
    """Só aceita arquivos .txt cuja primeira linha seja o MARCADOR."""
    # utf-8-sig tolera o BOM que alguns editores do Windows inserem.
    with caminho.open("r", encoding="utf-8-sig", errors="replace") as arquivo:
        primeira_linha = arquivo.readline().strip()
    if primeira_linha != MARCADOR:
        raise TravaSeguranca("sem o marcador de arquivo fictício na 1ª linha")


def _eh_artefato_gerado(nome: str) -> bool:
    return nome == ARQUIVO_AVISO or nome.endswith(SUFIXO_RESTAURADO)


def listar_originais(sandbox: Path) -> list[Path]:
    """Lista os .txt fictícios aprovados por todas as travas (sem recursão)."""
    aprovados: list[Path] = []
    for caminho in sorted(sandbox.glob("*.txt")):
        if _eh_artefato_gerado(caminho.name):
            continue
        try:
            real = validar_caminho(caminho, sandbox, extensoes={".txt"})
            exigir_marcador(real)
        except TravaSeguranca as erro:
            print(f"  [BLOQUEADO] {caminho.name}: {erro}")
            continue
        aprovados.append(real)

    if len(aprovados) > LIMITE_ARQUIVOS:
        raise TravaSeguranca(
            f"{len(aprovados)} arquivos no sandbox (limite {LIMITE_ARQUIVOS}); "
            "confira se a pasta correta está sendo usada"
        )
    return aprovados


# ---------------------------------------------------------------------------
# Utilidades de apresentação
# ---------------------------------------------------------------------------

def titulo(texto: str) -> None:
    print(LINHA)
    print(f" {texto}")
    print(LINHA)


def sha256(caminho: Path) -> str:
    return hashlib.sha256(caminho.read_bytes()).hexdigest()


def anatomia_token(token: bytes) -> None:
    """
    Decompõe um token Fernet para mostrar que ele não é "mágico":
    base64url( versão | timestamp | IV | texto cifrado | HMAC ).
    """
    bruto = base64.urlsafe_b64decode(token)
    versao = bruto[0]
    (timestamp,) = struct.unpack(">Q", bruto[1:9])
    iv = bruto[9:25]
    cifrado = bruto[25:-32]
    tag_hmac = bruto[-32:]
    momento = datetime.fromtimestamp(timestamp, tz=timezone.utc).astimezone()

    print(f"      versão ........ 0x{versao:02x} (1 byte, sempre 0x80 no Fernet)")
    print(f"      timestamp ..... {momento:%Y-%m-%d %H:%M:%S %z} (8 bytes, permite TTL)")
    print(f"      IV ............ {iv.hex()[:16]}... (16 bytes aleatórios)")
    print(f"      texto cifrado . {len(cifrado)} bytes (AES-128-CBC, múltiplo de 16 por causa do padding PKCS7)")
    print(f"      HMAC-SHA256 ... {tag_hmac.hex()[:16]}... (32 bytes, autentica tudo acima)")


# ---------------------------------------------------------------------------
# Operações do laboratório
# ---------------------------------------------------------------------------

def obter_chave(sandbox: Path, nova: bool) -> bytes:
    """
    Gera ou carrega a chave do laboratório.

    A chave fica DENTRO do sandbox só por didática, para que 'decifrar' possa
    rodar separado de 'cifrar'. Em produção ela ficaria num KMS/HSM ou cofre de
    segredos, com controle de acesso, e nunca ao lado dos dados que protege.
    """
    caminho_chave = validar_destino(sandbox / ARQUIVO_CHAVE, sandbox)
    if nova or not caminho_chave.exists():
        chave = Fernet.generate_key()
        caminho_chave.write_bytes(chave)
        print(f"  [CHAVE] nova chave gerada em {NOME_SANDBOX}/{ARQUIVO_CHAVE}")
    else:
        chave = validar_caminho(caminho_chave, sandbox, extensoes={".key"}).read_bytes()
        print(f"  [CHAVE] chave existente carregada de {NOME_SANDBOX}/{ARQUIVO_CHAVE}")

    print("          32 bytes aleatórios em base64url (44 caracteres):")
    print("          - 16 bytes de assinatura -> HMAC-SHA256 (integridade e autenticidade)")
    print("          - 16 bytes de cifragem   -> AES-128-CBC (confidencialidade)")
    return chave


def cifrar(sandbox: Path, fernet: Fernet, mostrar_anatomia: bool = True) -> list[Path]:
    """Gera <nome>.txt.enc para cada original aprovado; o original fica intacto."""
    gerados: list[Path] = []
    for original in listar_originais(sandbox):
        token = fernet.encrypt(original.read_bytes())
        destino = validar_destino(sandbox / f"{original.name}{SUFIXO_CIFRADO}", sandbox)
        destino.write_bytes(token)
        gerados.append(destino)
        print(f"  [CIFRADO] {original.name} ({original.stat().st_size} B) -> {destino.name} ({len(token)} B)")
        if mostrar_anatomia:
            anatomia_token(token)
            mostrar_anatomia = False  # a estrutura é igual para todos; basta mostrar uma vez
    if not gerados:
        print("  [AVISO] nenhum arquivo fictício aprovado para cifrar")
    return gerados


def decifrar(sandbox: Path, fernet: Fernet) -> list[tuple[Path, Path]]:
    """Gera <nome>.restaurado.txt a partir de cada .enc e devolve os pares (original, restaurado)."""
    pares: list[tuple[Path, Path]] = []
    for cifrado in sorted(sandbox.glob(f"*{SUFIXO_CIFRADO}")):
        try:
            cifrado = validar_caminho(cifrado, sandbox, extensoes={SUFIXO_CIFRADO})
        except TravaSeguranca as erro:
            print(f"  [BLOQUEADO] {cifrado.name}: {erro}")
            continue

        nome_original = cifrado.name.removesuffix(SUFIXO_CIFRADO)  # exemplo.txt
        try:
            claro = fernet.decrypt(cifrado.read_bytes())
        except InvalidToken:
            print(f"  [FALHA] {cifrado.name}: chave errada ou conteúdo adulterado")
            continue

        restaurado = validar_destino(
            sandbox / f"{Path(nome_original).stem}{SUFIXO_RESTAURADO}", sandbox
        )
        restaurado.write_bytes(claro)
        pares.append((sandbox / nome_original, restaurado))
        print(f"  [DECIFRADO] {cifrado.name} -> {restaurado.name}")
    if not pares:
        print("  [AVISO] nenhum arquivo .enc decifrado (rode 'cifrar' antes)")
    return pares


def comparar_integridade(pares: list[tuple[Path, Path]]) -> bool:
    """Prova a reversibilidade: o SHA-256 do restaurado deve ser idêntico ao do original."""
    tudo_ok = True
    for original, restaurado in pares:
        if not original.exists():
            print(f"  [INFO] {original.name} não existe mais; comparação ignorada")
            continue
        hash_original, hash_restaurado = sha256(original), sha256(restaurado)
        igual = hash_original == hash_restaurado
        tudo_ok &= igual
        print(f"  [{'OK' if igual else 'DIVERGENTE'}] {original.name}")
        print(f"        SHA-256 original    {hash_original[:32]}...")
        print(f"        SHA-256 restaurado  {hash_restaurado[:32]}...")
    return tudo_ok


def demonstrar_adulteracao(fernet: Fernet, cifrado: Path) -> None:
    """
    Inverte 1 bit do texto cifrado (em memória) e tenta decifrar. O HMAC falha
    e o Fernet recusa o token: criptografia autenticada impede que alguém
    altere dados cifrados sem ser percebido.
    """
    bruto = bytearray(base64.urlsafe_b64decode(cifrado.read_bytes()))
    bruto[30] ^= 0x01  # byte 30 cai dentro do texto cifrado (após versão+timestamp+IV)
    adulterado = base64.urlsafe_b64encode(bytes(bruto))
    try:
        fernet.decrypt(adulterado)
        print("  [ERRO] o token adulterado foi aceito (não deveria acontecer)")
    except InvalidToken:
        print(f"  [OK] 1 bit alterado em {cifrado.name} (só em memória) -> InvalidToken")
        print("        o HMAC-SHA256 detectou a adulteração; nada foi decifrado")

    chave_errada = Fernet(Fernet.generate_key())
    try:
        chave_errada.decrypt(cifrado.read_bytes())
    except InvalidToken:
        print("  [OK] decifrar com outra chave -> InvalidToken (sem a chave, não há volta)")


def gerar_aviso(sandbox: Path) -> Path:
    destino = validar_destino(sandbox / ARQUIVO_AVISO, sandbox)
    agora = datetime.now().astimezone()
    destino.write_text(TEXTO_AVISO.format(data=f"{agora:%Y-%m-%d %H:%M:%S %z}"), encoding="utf-8")
    print(f"  [AVISO] {NOME_SANDBOX}/{ARQUIVO_AVISO} gerado")
    return destino


def limpar(sandbox: Path) -> int:
    """Remove SOMENTE os artefatos gerados pelo laboratório; originais nunca são tocados."""
    alvos = [
        *sandbox.glob(f"*{SUFIXO_CIFRADO}"),
        *sandbox.glob(f"*{SUFIXO_RESTAURADO}"),
        sandbox / ARQUIVO_CHAVE,
        sandbox / ARQUIVO_AVISO,
    ]
    removidos = 0
    for alvo in alvos:
        if not alvo.exists():
            continue
        try:
            alvo = validar_destino(alvo, sandbox)
        except TravaSeguranca as erro:
            print(f"  [BLOQUEADO] {alvo.name}: {erro}")
            continue
        alvo.unlink()
        removidos += 1
        print(f"  [REMOVIDO] {alvo.name}")
    print(f"  {removidos} artefato(s) removido(s); arquivos fictícios originais preservados")
    return removidos


# ---------------------------------------------------------------------------
# Subcomandos
# ---------------------------------------------------------------------------

def cmd_demo(sandbox: Path) -> int:
    titulo("LAB FERNET - DEMONSTRAÇÃO COMPLETA (somente ./sandbox_teste/)")
    print(f"  [TRAVA] sandbox validado: {sandbox}")
    print("  [TRAVA] originais nunca são alterados; o lab gera cópias .enc e .restaurado.txt\n")

    print("[1/6] Gerando chave simétrica")
    fernet = Fernet(obter_chave(sandbox, nova=True))

    print("\n[2/6] Cifrando cópias dos arquivos fictícios")
    cifrados = cifrar(sandbox, fernet)
    if not cifrados:
        return 1

    print("\n[3/6] Decifrando com a MESMA chave")
    pares = decifrar(sandbox, fernet)

    print("\n[4/6] Conferindo integridade (SHA-256 original x restaurado)")
    reversivel = comparar_integridade(pares)

    print("\n[5/6] Testando adulteração e chave errada")
    demonstrar_adulteracao(fernet, cifrados[0])

    print("\n[6/6] Gerando aviso educacional")
    gerar_aviso(sandbox)

    print()
    titulo(
        "RESULTADO: cifragem reversível comprovada"
        if reversivel
        else "RESULTADO: divergência de integridade encontrada"
    )
    return 0 if reversivel else 1


def cmd_cifrar(sandbox: Path) -> int:
    titulo("LAB FERNET - CIFRAR")
    fernet = Fernet(obter_chave(sandbox, nova=False))
    return 0 if cifrar(sandbox, fernet) else 1


def cmd_decifrar(sandbox: Path) -> int:
    titulo("LAB FERNET - DECIFRAR")
    if not (sandbox / ARQUIVO_CHAVE).exists():
        print("  [ERRO] chave não encontrada; rode 'cifrar' ou 'demo' antes")
        return 1
    fernet = Fernet(obter_chave(sandbox, nova=False))
    pares = decifrar(sandbox, fernet)
    return 0 if pares and comparar_integridade(pares) else 1


def cmd_testar_trava(sandbox: Path) -> int:
    """
    Passa caminhos propositalmente perigosos APENAS para as funções de
    validação. Nenhum conteúdo é lido, escrito ou removido nesses caminhos.
    """
    titulo("LAB FERNET - TESTE DAS TRAVAS DE SEGURANÇA")
    print("  Cada caminho é só VALIDADO; nada fora do sandbox é lido ou alterado.\n")

    if os.name == "nt":
        arquivo_sistema = ("Arquivo de sistema", r"C:\Windows\win.ini",
                           Path(os.environ.get("SystemRoot", r"C:\Windows")) / "win.ini")
    else:
        arquivo_sistema = ("Arquivo de sistema", "/etc/hosts", Path("/etc/hosts"))

    casos = [
        ("Path traversal (..)", r"sandbox_teste\..\README.md", sandbox / ".." / "README.md"),
        arquivo_sistema,
        ("Documento do usuário", r"~\Documents\relatorio.txt", Path.home() / "Documents" / "relatorio.txt"),
        ("Subpasta (sem recursão)", r"sandbox_teste\sub\exemplo.txt", sandbox / "sub" / "exemplo.txt"),
        ("Extensão não permitida", r"sandbox_teste\planilha.xlsx", sandbox / "planilha.xlsx"),
        ("Arquivo inexistente", r"sandbox_teste\nao_existe.txt", sandbox / "nao_existe.txt"),
        ("Arquivo fictício válido", r"sandbox_teste\exemplo.txt", sandbox / "exemplo.txt"),
    ]

    bloqueios_esperados = len(casos) - 1
    bloqueados = 0
    for descricao, exibicao, caminho in casos:
        try:
            aprovado = validar_caminho(caminho, sandbox, extensoes={".txt"})
            exigir_marcador(aprovado)  # só chega aqui se estiver dentro do sandbox
            print(f"  ACEITO     {descricao:<24} {exibicao}")
        except TravaSeguranca as erro:
            bloqueados += 1
            print(f"  BLOQUEADO  {descricao:<24} {exibicao}")
            print(f"             motivo: {erro}")

    print()
    ok = bloqueados == bloqueios_esperados
    titulo(f"{bloqueados}/{bloqueios_esperados} caminhos perigosos bloqueados" + ("" if ok else " (FALHA)"))
    return 0 if ok else 1


def cmd_limpar(sandbox: Path) -> int:
    titulo("LAB FERNET - LIMPAR ARTEFATOS")
    limpar(sandbox)
    return 0


TEXTO_AVISO = """\
AVISO DE SIMULAÇÃO - LABORATÓRIO EDUCACIONAL DE SEGURANÇA DEFENSIVA
Gerado em: {data}

ESTE ARQUIVO NÃO É UM PEDIDO DE RESGATE.
Ele foi criado pelo script scripts/lab_criptografia_sandbox.py, que cifrou
CÓPIAS de arquivos fictícios dentro de ./sandbox_teste/. Os originais continuam
intactos e a chave está em chave_lab.key, na mesma pasta, apenas por didática.

------------------------------------------------------------------------------
1. COMO OCORREM INCIDENTES DE INDISPONIBILIDADE DE DADOS
------------------------------------------------------------------------------
- Acesso inicial: phishing, credenciais vazadas, RDP/VPN exposto sem MFA ou
  vulnerabilidade sem correção em um serviço exposto à internet.
- Escalada e movimento lateral: o atacante obtém privilégios administrativos e
  alcança servidores de arquivos, hipervisores e o próprio sistema de backup.
- Inibição da recuperação (MITRE ATT&CK T1490): cópias de sombra apagadas,
  serviços de backup desativados e backups acessíveis pela rede cifrados ou
  removidos.
- Impacto (T1486): os dados são cifrados com uma chave que só o atacante
  possui. Com algoritmos modernos (AES), sem a chave não há reversão prática,
  exatamente como este laboratório mostra com o teste de "chave errada".
- Dupla extorsão: muitas vezes os dados são copiados para fora ANTES da
  cifragem, e o vazamento vira uma segunda ameaça.

------------------------------------------------------------------------------
2. COMO BACKUPS IMUTÁVEIS MITIGAM O IMPACTO
------------------------------------------------------------------------------
- Imutabilidade (WORM / Object Lock em modo compliance): nem um administrador
  com credenciais comprometidas consegue alterar ou apagar a cópia antes do
  fim do período de retenção.
- Regra 3-2-1-1-0: 3 cópias, 2 mídias diferentes, 1 fora do local, 1 offline
  ou imutável e 0 erros nos testes de restauração.
- Isolamento de credenciais: a administração do backup usa contas separadas
  do domínio de produção, com MFA resistente a phishing.
- Testes periódicos de restauração com RTO/RPO medidos: backup que nunca foi
  restaurado não é um backup confiável.
- Limite importante: backup devolve a DISPONIBILIDADE, mas não desfaz um
  vazamento. Para a confidencialidade entram criptografia em repouso, DLP,
  segmentação de rede e monitoramento do tráfego de saída.

------------------------------------------------------------------------------
3. O QUE ESTE LABORATÓRIO DEMONSTRA
------------------------------------------------------------------------------
- Cifragem simétrica é reversível SOMENTE com a chave correta.
- O Fernet autentica o conteúdo (HMAC-SHA256): alterar 1 bit invalida o token.
- Proteger a chave (KMS/HSM, controle de acesso, rotação) é tão importante
  quanto proteger os próprios dados.

Para remover os artefatos gerados:
    python scripts/lab_criptografia_sandbox.py limpar
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Laboratório Fernet restrito a ./sandbox_teste/ (alvo fixo, sem argumentos de caminho).",
    )
    sub = parser.add_subparsers(dest="comando", required=True)
    comandos = {
        "demo": (cmd_demo, "fluxo completo: chave, cifrar, decifrar, integridade, adulteração, aviso"),
        "cifrar": (cmd_cifrar, "gera cópias .enc dos arquivos fictícios"),
        "decifrar": (cmd_decifrar, "gera .restaurado.txt a partir dos .enc e confere SHA-256"),
        "testar-trava": (cmd_testar_trava, "mostra caminhos perigosos sendo recusados"),
        "limpar": (cmd_limpar, "remove apenas os artefatos gerados pelo lab"),
    }
    for nome, (_, ajuda) in comandos.items():
        sub.add_parser(nome, help=ajuda)

    args = parser.parse_args(argv)
    try:
        sandbox = garantir_sandbox()
        return comandos[args.comando][0](sandbox)
    except TravaSeguranca as erro:
        print(f"[TRAVA DE SEGURANÇA] execução interrompida: {erro}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
