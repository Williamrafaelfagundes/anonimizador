"""
============================================================
  Microsoft Presidio + LGPD aplicado ao Log MikroTik
  Sprint 2 - Projeto Integrador: Ciência e Inovação
  Equipe: Cristian, Daniel, Marco, Pedro e William
============================================================

O que esse script faz:
  1. Lê o log do roteador MikroTik
  2. Detecta dados sensíveis (IPs, MACs, usuários, tentativas de login)
  3. Anonimiza esses dados usando o Microsoft Presidio
  4. Salva o log anonimizado + um relatório com estatísticas
  5. Tudo alinhado com os princípios da LGPD (Lei 13.709/2018)
"""

import re
import hashlib
import json
import time
from pathlib import Path
from datetime import datetime
from collections import defaultdict

# ── Presidio ──────────────────────────────────────────────
from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern,
    RecognizerRegistry,
)
from presidio_analyzer.nlp_engine import SpacyNlpEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
import spacy

# ══════════════════════════════════════════════════════════
#  CONFIGURAÇÕES — edite aqui se precisar
# ══════════════════════════════════════════════════════════

LOG_ENTRADA  = "mikrotik_router_log.log"   # arquivo original
LOG_SAIDA    = "log_anonimizado.log"        # log sem dados sensíveis
RELATORIO    = "relatorio_lgpd.json"        # estatísticas e achados

# Quantas linhas processar (None = todas as 738.846 linhas)
# Use um número pequeno (ex: 5000) para testar mais rápido
LIMITE_LINHAS = None

# Método de anonimização para IPs:
#   "hash"    → substitui pelo hash SHA-256 (permite rastrear o mesmo IP anonimamente)
#   "mascara" → substitui por <IP_ANONIMIZADO>
METODO_IP  = "hash"

# Método de anonimização para MACs:
#   "hash"    → hash SHA-256
#   "mascara" → substitui por <MAC_ANONIMIZADO>
METODO_MAC = "mascara"

# Entidades que o Presidio nativo reconhece mas NÃO queremos usar
# (evita falsos positivos: datas do log sendo marcadas como telefone etc.)
ENTIDADES_IGNORAR = {
    "PHONE_NUMBER", "DATE_TIME", "US_DRIVER_LICENSE", "US_BANK_NUMBER",
    "US_SSN", "US_ITIN", "US_PASSPORT", "NRP", "SG_NRIC_FIN",
    "AU_ABN", "AU_ACN", "AU_TFN", "AU_MEDICARE", "UK_NHS",
    "IN_PAN", "IN_AADHAAR", "IN_VEHICLE_REGISTRATION", "ES_NIF",
    "IT_FISCAL_CODE", "IT_DRIVER_LICENSE", "IT_VAR_CODE", "IT_PASSPORT",
    "IT_IDENTITY_CARD", "PL_PESEL", "FI_PERSONAL_IDENTITY_CODE",
    "CRYPTO", "IBAN_CODE", "MEDICAL_LICENSE", "EMAIL_ADDRESS",
    "PERSON", "LOCATION", "ORGANIZATION",
}

# Entidades que realmente queremos detectar
ENTIDADES_ALVO = {
    "IP_ADDRESS",
    "MAC_ADDRESS",
    "USUARIO_LOGIN",
    "TENTATIVA_LOGIN_FALHA",
}


# ══════════════════════════════════════════════════════════
#  PASSO 1 — Preparar o Microsoft Presidio
# ══════════════════════════════════════════════════════════

def criar_engine_presidio():
    """
    Cria e configura o Presidio com:
      - Reconhecedor nativo de IP_ADDRESS (já vem embutido no Presidio)
      - Reconhecedor customizado de endereços MAC
      - Reconhecedor customizado de logins de usuário
      - Reconhecedor customizado de tentativas de login falho
    """
    print("[1/4] Configurando o Microsoft Presidio...")

    # Criar modelo de linguagem vazio (funciona sem precisar baixar da internet)
    # Usa a pasta temporária do sistema (compatível com Windows, Linux e Mac)
    import tempfile, os
    modelo_path = os.path.join(tempfile.gettempdir(), "blank_en_model")
    spacy.blank("en").to_disk(modelo_path)
    nlp_engine = SpacyNlpEngine(
        models=[{"lang_code": "en", "model_name": modelo_path}]
    )

    # Criar registro de reconhecedores com apenas os nativos que queremos
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers()

    # Remover reconhecedores que causam falsos positivos nos logs de rede
    reconhecedores_remover = [
        r for r in registry.recognizers
        if r.supported_entities and
           any(e in ENTIDADES_IGNORAR for e in r.supported_entities)
    ]
    for rec in reconhecedores_remover:
        try:
            registry.remove_recognizer(rec.name)
        except Exception:
            pass

    # ── Reconhecedor de endereços MAC ─────────────────────────────────────
    # Formato: XX:XX:XX:XX:XX:XX  (ex: 24:92:95:31:6F:14)
    # score=0.95 → alta confiança (regex muito específico)
    # context  → palavras que aumentam a confiança quando aparecem perto
    mac_recognizer = PatternRecognizer(
        supported_entity="MAC_ADDRESS",
        name="MikroTik MAC Recognizer",
        patterns=[
            Pattern(
                name="mac_formato_padrao",
                regex=r"\b([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b",
                score=0.95,
            )
        ],
        context=["mac", "client", "connected", "disconnected", "lease", "address"],
    )
    registry.add_recognizer(mac_recognizer)

    # ── Reconhecedor de logins de usuário ─────────────────────────────────
    # Captura frases como: "user admin logged in via winbox"
    usuario_recognizer = PatternRecognizer(
        supported_entity="USUARIO_LOGIN",
        name="MikroTik User Login Recognizer",
        patterns=[
            Pattern(
                name="usuario_logado",
                regex=r"user\s+\w+\s+logged\s+in\s+via\s+\w+",
                score=0.90,
            )
        ],
    )
    registry.add_recognizer(usuario_recognizer)

    # ── Reconhecedor de tentativas de login falho ──────────────────────────
    # Captura: "failed login attempt from 78.99.190.17"
    falha_recognizer = PatternRecognizer(
        supported_entity="TENTATIVA_LOGIN_FALHA",
        name="MikroTik Failed Login Recognizer",
        patterns=[
            Pattern(
                name="tentativa_login_falho",
                regex=r"failed\s+login\s+attempt\s+from\s+[\d\.]+",
                score=0.95,
            )
        ],
    )
    registry.add_recognizer(falha_recognizer)

    # Montar as engines
    analyzer   = AnalyzerEngine(registry=registry, nlp_engine=nlp_engine)
    anonymizer = AnonymizerEngine()

    print("    OK - Presidio configurado! Entidades ativas:")
    print("      - IP_ADDRESS             (reconhecedor nativo)")
    print("      - MAC_ADDRESS            (reconhecedor customizado com regex)")
    print("      - USUARIO_LOGIN          (reconhecedor customizado com regex)")
    print("      - TENTATIVA_LOGIN_FALHA  (reconhecedor customizado com regex)")

    return analyzer, anonymizer


# ══════════════════════════════════════════════════════════
#  PASSO 2 — Funções de anonimização
# ══════════════════════════════════════════════════════════

def gerar_hash(valor: str) -> str:
    """
    Gera um hash SHA-256 do valor e retorna os primeiros 12 caracteres.
    Isso permite saber se dois registros têm o MESMO IP sem revelar qual é.
    Alinhado ao Art. 6, VII da LGPD (segurança dos dados).
    """
    return hashlib.sha256(valor.encode()).hexdigest()[:12].upper()


def anonimizar_linha(linha: str, analyzer, anonymizer, contadores: dict) -> str:
    """
    Processa uma única linha do log:
      1. Usa o Presidio para detectar entidades sensíveis
      2. Filtra apenas as entidades que nos interessam (ENTIDADES_ALVO)
      3. Aplica a anonimização conforme configurado
      4. Atualiza os contadores para o relatório
    """
    # Detectar todas as entidades na linha
    todos_resultados = analyzer.analyze(text=linha, language="en")

    # Filtrar apenas as entidades que queremos anonimizar
    resultados = [r for r in todos_resultados if r.entity_type in ENTIDADES_ALVO]

    if not resultados:
        return linha  # nenhum dado sensível → linha fica igual

    # Atualizar contadores para o relatório
    for r in resultados:
        contadores[r.entity_type] += 1

    # Definir como substituir cada tipo de entidade
    operadores = {}

    for r in resultados:
        entidade = r.entity_type
        trecho   = linha[r.start:r.end]  # valor original detectado

        if entidade == "IP_ADDRESS":
            if METODO_IP == "hash":
                substituto = f"<IP:{gerar_hash(trecho)}>"
            else:
                substituto = "<IP_ANONIMIZADO>"
            operadores[entidade] = OperatorConfig("replace", {"new_value": substituto})

        elif entidade == "MAC_ADDRESS":
            if METODO_MAC == "hash":
                substituto = f"<MAC:{gerar_hash(trecho)}>"
            else:
                substituto = "<MAC_ANONIMIZADO>"
            operadores[entidade] = OperatorConfig("replace", {"new_value": substituto})

        elif entidade == "USUARIO_LOGIN":
            operadores[entidade] = OperatorConfig(
                "replace",
                {"new_value": "user <USUARIO_ANONIMIZADO> logged in via <PROTOCOLO>"}
            )

        elif entidade == "TENTATIVA_LOGIN_FALHA":
            operadores[entidade] = OperatorConfig(
                "replace",
                {"new_value": "failed login attempt from <IP_ATACANTE_ANONIMIZADO>"}
            )

    # Aplicar a anonimizacao com o Presidio Anonymizer
    resultado_anon = anonymizer.anonymize(
        text=linha,
        analyzer_results=resultados,
        operators=operadores,
    )

    return resultado_anon.text


# ══════════════════════════════════════════════════════════
#  PASSO 3 — Processar o arquivo completo
# ══════════════════════════════════════════════════════════

def processar_log(analyzer, anonymizer):
    """
    Le o log linha a linha, anonimiza cada uma e salva no arquivo de saida.
    Processa em streaming (nao carrega tudo na memoria) para aguentar
    arquivos grandes como o do MikroTik com 738.846 linhas.
    """
    if not Path(LOG_ENTRADA).exists():
        print(f"\n  ERRO: Arquivo '{LOG_ENTRADA}' nao encontrado.")
        print("  Coloque o arquivo na mesma pasta que este script.\n")
        return None

    print(f"\n[2/4] Abrindo '{LOG_ENTRADA}'...")

    contadores   = defaultdict(int)
    linhas_anon  = 0
    total_linhas = 0
    inicio       = time.time()

    with (
        open(LOG_ENTRADA, "r", encoding="utf-8", errors="replace") as f_in,
        open(LOG_SAIDA,   "w", encoding="utf-8") as f_out,
    ):
        # Cabecalho informativo no arquivo de saida
        f_out.write(
            f"# ========================================================\n"
            f"# Log anonimizado pelo Microsoft Presidio\n"
            f"# Data: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"# Projeto: Sprint 2 - LGPD + MikroTik\n"
            f"# Metodo IPs : {METODO_IP}\n"
            f"# Metodo MACs: {METODO_MAC}\n"
            f"# ========================================================\n"
        )

        print("[3/4] Processando linhas (isso pode demorar alguns minutos)...")

        for i, linha in enumerate(f_in, start=1):

            if LIMITE_LINHAS and i > LIMITE_LINHAS:
                break

            linha = linha.rstrip("\n")
            linha_anon = anonimizar_linha(linha, analyzer, anonymizer, contadores)

            if linha_anon != linha:
                linhas_anon += 1

            f_out.write(linha_anon + "\n")
            total_linhas += 1

            # Mostrar progresso a cada 10.000 linhas
            if i % 10_000 == 0:
                elapsed = time.time() - inicio
                print(f"    -> {i:,} linhas | {elapsed:.0f}s decorridos")

    return contadores, total_linhas, linhas_anon, time.time() - inicio


# ══════════════════════════════════════════════════════════
#  PASSO 4 — Gerar relatorio para auditoria LGPD
# ══════════════════════════════════════════════════════════

def gerar_relatorio(contadores, total, anon, tempo):
    """
    Cria um arquivo JSON com:
      - O que foi processado
      - Quantos dados sensiveis foram encontrados por tipo
      - Como o processo se alinha a LGPD
    Esse relatorio pode ser usado para auditoria e compliance.
    """
    print("\n[4/4] Gerando relatorio LGPD...")

    relatorio = {
        "projeto": "Sprint 2 - Microsoft Presidio + LGPD aplicado ao Log MikroTik",
        "equipe": ["Cristian", "Daniel", "Marco", "Pedro", "William"],
        "data_processamento": datetime.now().isoformat(),
        "arquivos": {
            "entrada": LOG_ENTRADA,
            "saida_anonimizado": LOG_SAIDA,
            "relatorio": RELATORIO,
        },
        "configuracao_usada": {
            "metodo_anonimizacao_ip":  METODO_IP,
            "metodo_anonimizacao_mac": METODO_MAC,
            "limite_linhas": LIMITE_LINHAS or "sem limite (arquivo completo)",
        },
        "estatisticas": {
            "total_linhas_processadas":   total,
            "linhas_com_dados_sensiveis": anon,
            "percentual_sensivel":        f"{(anon/total*100):.2f}%" if total else "0%",
            "tempo_processamento_segundos": round(tempo, 1),
            "linhas_por_segundo":           round(total / tempo, 0) if tempo > 0 else 0,
        },
        "ocorrencias_por_entidade": {
            tipo: qtd for tipo, qtd in sorted(contadores.items())
        },
        "alinhamento_lgpd": {
            "Art_6_III_Minimizacao": {
                "descricao": "Finalidade - coleta limitada ao necessario",
                "aplicacao": "IPs e MACs removidos/hasheados, preservando apenas eventos de auditoria",
            },
            "Art_6_VII_Seguranca": {
                "descricao": "Medidas tecnicas de protecao",
                "aplicacao": f"Hash SHA-256 aplicado nos IPs (metodo configurado: '{METODO_IP}')",
            },
            "Art_6_VIII_Prevencao": {
                "descricao": "Prevencao de danos ao titular",
                "aplicacao": "Dados anonimizados antes de qualquer compartilhamento externo",
            },
            "Art_6_IX_Nao_Discriminacao": {
                "descricao": "Nao utilizacao para fins discriminatorios",
                "aplicacao": "Combinacao IP+MAC+horario desfeita pela anonimizacao",
            },
        },
    }

    with open(RELATORIO, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, ensure_ascii=False, indent=2)

    return relatorio


# ══════════════════════════════════════════════════════════
#  DEMONSTRACAO — mostra exemplos antes de processar tudo
# ══════════════════════════════════════════════════════════

def demonstrar(analyzer, anonymizer):
    """
    Mostra 4 exemplos de linhas antes e depois da anonimizacao.
    Util para entender o que o Presidio esta fazendo.
    """
    print("\n" + "-" * 62)
    print("  DEMONSTRACAO - exemplos de anonimizacao")
    print("-" * 62)

    exemplos = [
        ("IP publico",
         "Jan/08/2026 15:14:31 routing,info: firewall accepted packet from 105.89.221.80"),
        ("MAC + IP",
         "Jan/08/2026 14:12:23 interface,link: wireless client connected mac 24:92:95:31:6F:14 ip 187.23.191.189"),
        ("Login de usuario",
         "Jan/08/2026 02:56:37 dhcp,info: user admin logged in via winbox"),
        ("Tentativa falha",
         "Mar/22/2026 11:27:58 login,failed: failed login attempt from 78.99.190.17"),
    ]

    contadores_demo = defaultdict(int)
    for tipo, linha in exemplos:
        linha_anon = anonimizar_linha(linha, analyzer, anonymizer, contadores_demo)
        print(f"\n  [{tipo}]")
        print(f"  ANTES : {linha}")
        print(f"  DEPOIS: {linha_anon}")

    print("\n" + "-" * 62)


# ══════════════════════════════════════════════════════════
#  MAIN — orquestra tudo
# ══════════════════════════════════════════════════════════

def main():
    print("=" * 62)
    print("  Microsoft Presidio + LGPD - Log MikroTik")
    print("  Sprint 2 | Equipe: Cristian, Daniel, Marco, Pedro, William")
    print("=" * 62)

    # Passo 1: configurar Presidio
    analyzer, anonymizer = criar_engine_presidio()

    # Demonstracao de exemplos
    demonstrar(analyzer, anonymizer)

    # Passo 2 + 3: processar o arquivo
    resultado = processar_log(analyzer, anonymizer)
    if resultado is None:
        return

    contadores, total, anon, tempo = resultado

    # Passo 4: gerar relatorio
    gerar_relatorio(contadores, total, anon, tempo)

    # Resumo final
    print("\n" + "=" * 62)
    print("  PROCESSAMENTO CONCLUIDO COM SUCESSO")
    print("=" * 62)
    print(f"  Linhas processadas    : {total:,}")
    print(f"  Linhas anonimizadas   : {anon:,}  ({anon/total*100:.1f}%)")
    print(f"  Tempo total           : {tempo:.1f}s")
    print()
    print("  Dados sensiveis detectados e anonimizados:")
    for tipo, qtd in sorted(contadores.items()):
        print(f"    - {tipo:<30} {qtd:,} ocorrencias")
    print()
    print("  Arquivos gerados:")
    print(f"    {LOG_SAIDA:<35} <- log sem dados pessoais")
    print(f"    {RELATORIO:<35} <- relatorio para auditoria LGPD")
    print("=" * 62)


if __name__ == "__main__":
    main()
