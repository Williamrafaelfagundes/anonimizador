# Microsoft Presidio + LGPD aplicado ao Log MikroTik
**Sprint 2 — Projeto Integrador: Ciência e Inovação**
Equipe: Cristian, Daniel, Marco, Pedro e William

---

## O que é esse projeto?

Esse projeto aplica o **Microsoft Presidio** — uma ferramenta open-source da Microsoft para desidentificação de dados — nos logs de um roteador MikroTik, alinhando o processo com os princípios da **LGPD (Lei 13.709/2018)**.

O log original contém **738.846 linhas** com dados sensíveis como endereços IP, endereços MAC, nomes de usuários e tentativas de login. O script detecta e anonimiza esses dados automaticamente.

---

## Estrutura do projeto

```
presidio_mikrotik/
│
├── anonimizador.py          ← script principal (rode esse)
├── requirements.txt         ← dependências Python
├── README.md                ← este arquivo
│
├── mikrotik_router_log.log  ← log original (coloque aqui)
│
├── log_anonimizado.log      ← gerado automaticamente
└── relatorio_lgpd.json      ← gerado automaticamente
```

---

## Como instalar e rodar

### 1. Instalar as dependências

```bash
pip install -r requirements.txt
```

### 2. Colocar o arquivo de log na pasta

Copie o arquivo `mikrotik_router_log.log` para a mesma pasta do script.

### 3. Rodar o script

```bash
python anonimizador.py
```

### 4. Ver os resultados

- `log_anonimizado.log` → log sem dados pessoais
- `relatorio_lgpd.json` → relatório com estatísticas para auditoria

---

## O que o Presidio detecta e anonimiza?

| Dado sensível | Exemplo original | Após anonimização |
|---|---|---|
| Endereço IP | `105.89.221.80` | `<IP:5700FEE0A6BC>` (hash SHA-256) |
| Endereço MAC | `24:92:95:31:6F:14` | `<MAC_ANONIMIZADO>` |
| Login de usuário | `user admin logged in via winbox` | `user <USUARIO_ANONIMIZADO> logged in via <PROTOCOLO>` |
| Tentativa falha | `failed login attempt from 78.99.190.17` | `failed login attempt from <IP_ATACANTE_ANONIMIZADO>` |

---

## Alinhamento com a LGPD

| Artigo | Princípio | Como aplicamos |
|---|---|---|
| Art. 6º, III | Minimização | Removemos IPs e MACs que não são necessários |
| Art. 6º, VII | Segurança | Hash SHA-256 nos IPs antes de armazenar |
| Art. 6º, VIII | Prevenção | Dados anonimizados antes de compartilhar |
| Art. 6º, IX | Não discriminação | Combinação IP+MAC+horário desfeita |

---

## Configurações (no topo do `anonimizador.py`)

```python
LIMITE_LINHAS = None   # None = processa tudo; 5000 = testa rápido
METODO_IP     = "hash"    # "hash" ou "mascara"
METODO_MAC    = "mascara" # "hash" ou "mascara"
```

---

## Por que o hash é útil?

Quando usamos `METODO_IP = "hash"`, o mesmo IP sempre gera o mesmo hash.
Isso significa que podemos **rastrear padrões** (ex: quantas vezes o mesmo IP tentou login) **sem saber qual é o IP real** — ideal para análise de segurança com conformidade à LGPD.

Exemplo:
```
# IP original: 78.99.190.17
# Hash SHA-256: 0F3A7B2C91DE  (sempre o mesmo para esse IP)

failed login attempt from <IP:0F3A7B2C91DE>  ← linha 1
failed login attempt from <IP:0F3A7B2C91DE>  ← linha 2  (mesmo atacante!)
```

---

## Reconhecedores customizados

O Presidio já detecta IPs nativamente. Para os dados específicos do MikroTik, criamos reconhecedores customizados usando **expressões regulares (regex)**:

```python
# Endereços MAC: XX:XX:XX:XX:XX:XX
regex=r"\b([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b"

# Logins: "user admin logged in via winbox"
regex=r"user\s+\w+\s+logged\s+in\s+via\s+\w+"

# Tentativas falhas: "failed login attempt from IP"
regex=r"failed\s+login\s+attempt\s+from\s+[\d\.]+"
```
