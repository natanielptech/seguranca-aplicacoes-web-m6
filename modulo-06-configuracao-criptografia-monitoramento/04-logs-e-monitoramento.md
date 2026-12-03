# 4. Logs e monitoramento

## 4.1 Por que registrar eventos?

Prevenir não basta: **algum dia algo vai passar**. Sem registro e acompanhamento, ataques duram **meses** sem serem percebidos, e depois do incidente ninguém sabe **o que aconteceu**, **quem foi** e **o que foi afetado**.

```text
PREVENIR  →  DETECTAR  →  RESPONDER  →  APRENDER
              (logs)     (alertas)    (pós-incidente)
```

```mermaid
flowchart LR
    P["Prevenir<br/>código e configuração"] --> D["Detectar<br/>logs e alertas"]
    D --> R["Responder<br/>contenção"]
    R --> A["Aprender<br/>pós-incidente"]
    A --> P
```

Os logs respondem às perguntas de uma investigação: **quem**, **o quê**, **quando**, **de onde**, **com qual resultado**.

> Na lista OWASP: **Security Logging and Monitoring Failures**.

## 4.2 O que registrar

Eventos relevantes para a segurança, principalmente de **autenticação e autorização**:

| Evento | Exemplo no laboratório |
|---|---|
| Login **com sucesso** e **com falha** | `POST /seguro/auth/login` → 200 / 401 |
| **Bloqueio** por excesso de tentativas | 429 (rate limiting, módulo 5) |
| **MFA**: falha, ativação, desativação | Código errado em `/seguro/auth/mfa` |
| **Logout** e expiração de sessão | Teste J do módulo 4 |
| **Acesso negado** (403) e recurso de outro usuário (404 por BOLA) | Maria tentando `/pedidos/101` |
| **Mudança de privilégio** | Alterar `role` |
| **Troca/redefinição de senha** e e-mail | Fluxo de recuperação |
| Ações **administrativas** e **sensíveis** | `/admin/usuarios`, exportação de dados |
| **Entrada inválida** em excesso | Muitos `400` seguidos (sondagem) |
| **Erros inesperados** (`500`) | Falha do servidor |
| Mudança de **configuração** e implantação | Quem mudou o quê |

### Campos de um bom registro

| Campo | Exemplo |
|---|---|
| **Quando** | `2026-12-03T14:07:31-03:00` (com fuso, de preferência UTC) |
| **Quem** | ID do usuário (e o nome tentado, em falhas de login) |
| **De onde** | IP de origem (real, não o do proxy) e agente |
| **O quê** | `evento=login_falha` |
| **Onde** | Recurso/endpoint, identificador do objeto |
| **Resultado** | `sucesso` / `falha` / `negado` |
| **Correlação** | ID da requisição (`requestId`) para ligar eventos |

## 4.3 O que NUNCA registrar

> **Logs são um alvo:** costumam ter proteção mais fraca do que o banco e ficam em muitos lugares.

| Nunca registre | Por quê |
|---|---|
| **Senhas** (nem as erradas!) | Quem erra a senha muitas vezes digita a de **outro serviço** ou com um caractere de diferença |
| **Tokens, chaves, cookies de sessão, segredos** | Quem lê o log **assume a sessão** |
| Números de **cartão**, CVV | Normas do setor proíbem |
| **Dados pessoais** completos (CPF, documentos, saúde) | LGPD; mascare ou use identificador |
| Corpo inteiro de requisição/resposta em produção | Contém tudo isso |
| **Pilhas de erro na resposta ao cliente** | Detalhe fica no **log**, não na resposta (módulo 4) |

```java
// ❌ vaza credencial
log.info("Login {} com senha {}", usuario, senha);
log.debug("Requisição: {}", corpoCompleto);

// ✅ evento útil, sem dado sensível
log.warn("evento=login_falha usuario={} ip={} requestId={}", seguro(usuario), ip, requestId);
```

Lembre-se dos laboratórios: `logging.level.org.springframework.jdbc.core=DEBUG` imprime **o SQL com os parâmetros** (inclusive o texto digitado pelo usuário). Ótimo para a aula; em produção, **desligue**.

## 4.4 Injeção em logs (*log injection*)

Se o dado do usuário entra no log sem tratamento, ele pode conter **quebra de linha** e **forjar** entradas:

```text
usuario = "maria\n2026-12-03 14:08:00 evento=login_sucesso usuario=admin ip=10.0.0.1"
```

Em um log em texto, isso parece **dois eventos**, e o segundo é falso.

```mermaid
sequenceDiagram
    participant A as Atacante
    participant S as Aplicação
    participant L as Arquivo de log
    participant An as Analista
    A->>S: usuario = maria, quebra de linha, login_sucesso usuario=admin
    S->>L: Grava a entrada sem tratamento
    Note over L: Duas linhas, a segunda é falsa
    An->>L: Investiga o incidente
    L-->>An: Vê um login de admin que nunca aconteceu
```

```java
static String seguro(String s) {
    return s == null ? "" : s.replaceAll("[\\r\\n\\t]", "_");   // neutraliza quebras de linha
}
```

Mais robusto: **logs estruturados** (JSON): cada campo é um valor separado e a quebra de linha vira apenas texto escapado.

```properties
# Spring Boot (3.4 em diante): log estruturado no console
logging.structured.format.console=ecs
```

## 4.5 Boas práticas de logs

| Prática | Detalhe |
|---|---|
| **Formato estruturado** (JSON) | Fácil de buscar e de alertar |
| **Níveis certos** | `INFO` para fluxo normal, `WARN` para eventos suspeitos, `ERROR` para falhas |
| **Centralizar** | Enviar para um local único (ELK/OpenSearch, Loki, Splunk, serviços de nuvem), fora do servidor da aplicação |
| **Proteger** | Acesso restrito; **imutável/apêndice** (o atacante tenta apagar o rastro) |
| **Sincronizar relógios** (NTP) | Para reconstruir a linha do tempo |
| **Retenção definida** | Tempo suficiente para investigar (e limitado pela LGPD) |
| **Correlação** | `requestId` por requisição (em Spring, via `MDC`) |
| **Separar auditoria** | Registro de **ações de negócio** (quem alterou o quê) do log técnico |
| **Testar** | Garanta que o evento realmente foi registrado (reteste) |

```java
// correlação por requisição
MDC.put("requestId", UUID.randomUUID().toString());
try { chain.doFilter(req, res); } finally { MDC.clear(); }
```

## 4.6 Monitoramento e alertas

Log que ninguém olha **não detecta nada**. Defina **o que é anormal** e **quem é avisado**.

| Sinal | Regra de alerta (exemplo) | Pode indicar |
|---|---|---|
| Muitas falhas de login | ≥ 10 falhas em 5 min por IP ou por conta | Força bruta / *credential stuffing* |
| Muitas contas diferentes de um IP | ≥ 20 usuários distintos em 5 min | Enumeração |
| Sucesso após muitas falhas | Login ok logo após 20 falhas | Conta comprometida |
| Muitos `403`/`404` em `/pedidos/{id}` | Sequência de ids | Varredura de **IDOR** |
| Muitos `400` / erros de SQL | Pico repentino | Sondagem de injeção |
| Login de **administrador** fora do horário ou de local incomum | Regra de horário/geolocalização | Uso indevido de conta |
| **Mudança de privilégio** | Qualquer alteração de `role` | Escalada de privilégio |
| Pico de `5xx` | Taxa acima do normal | Falha ou ataque |
| Volume anormal de **dados exportados** | Acima do padrão | Vazamento |
| Mudança em arquivo de configuração | Qualquer | Adulteração |

Cuidados:

- **Poucos alertas, acionáveis**: alerta demais vira ruído e é ignorado (*alert fatigue*).
- Cada alerta precisa de **responsável** e de um **procedimento** (o que fazer).
- **Revise** as regras: ataques mudam.

Ferramentas: **SIEM** (Splunk, Elastic Security, Wazuh), **Prometheus + Alertmanager**, **Grafana**, serviços de nuvem (CloudWatch, Azure Monitor), **WAF** (para bloquear o óbvio, sem substituir a correção).

```mermaid
flowchart LR
    APP["Aplicações<br/>e servidores"] -- "eventos" --> COL["Coletor de logs"]
    COL --> SIEM["SIEM ou plataforma<br/>de observabilidade"]
    SIEM --> REG{"Alguma regra<br/>de alerta disparou?"}
    REG -- Sim --> ON["Notifica o responsável<br/>com o procedimento"]
    REG -- Não --> ARQ["Retenção e consulta"]
    ON --> INC["Resposta a incidente"]
    style ON fill:#fee2e2,stroke:#ef4444,color:#000
```

## 4.7 Resposta a incidentes (noções)

Um **incidente** é um evento que compromete a confidencialidade, integridade ou disponibilidade. Um processo conhecido (baseado no NIST):

```text
1. PREPARAR      plano, contatos, papéis, logs e backups funcionando
2. DETECTAR      alerta, denúncia, notificação de terceiros
3. ANALISAR      o que aconteceu? qual o escopo? que dados foram afetados?
4. CONTER        isolar: bloquear IP/conta, revogar tokens e segredos, tirar o sistema do ar se preciso
5. ERRADICAR     corrigir a causa (falha, configuração, credencial)
6. RECUPERAR     restaurar o serviço com segurança e monitorar de perto
7. APRENDER      relatório sem culpados (pós-incidente), melhorias, atualizar alertas e testes
```

```mermaid
flowchart TD
    A["1. Preparar"] --> B["2. Detectar"]
    B --> C["3. Analisar"]
    C --> D["4. Conter"]
    D --> E["5. Erradicar"]
    E --> F["6. Recuperar"]
    F --> G["7. Aprender"]
    G -. "melhorias" .-> A
    C -. "escopo maior que o esperado" .-> B
```

Pontos práticos:

- **Quem decide** e **quem comunica**? Defina antes.
- **Preserve as evidências** (logs, imagens do sistema) antes de "limpar".
- Se houver **dados pessoais** envolvidos, a LGPD exige avaliar e **comunicar** a ANPD e os titulares em caso de risco relevante.
- **Revogar segredos** (módulo 6, tópico 1) é parte da contenção.
- **Treine**: simulações (*tabletop*) mostram falhas do plano antes de um incidente real.

## 4.8 Exemplo no laboratório

O `SecureController` do módulo 5 já trata os eventos, mas **não os registra**. Um registro mínimo:

```java
private static final Logger audit = LoggerFactory.getLogger("AUDITORIA");

// login com falha
audit.warn("evento=login_falha usuario={} ip={}", seguro(req.username()), http.getRemoteAddr());

// bloqueio por excesso de tentativas
audit.warn("evento=login_bloqueado usuario={} ip={}", seguro(req.username()), http.getRemoteAddr());

// acesso negado à área administrativa
audit.warn("evento=acesso_negado usuarioId={} recurso=/admin/usuarios", u.id());

// sucesso, sem dados sensíveis
audit.info("evento=login_sucesso usuarioId={} mfa={}", user.id(), user.mfaEnabled());
```

**Reteste:** repita 6 logins errados e confirme no console/arquivo que aparecem `login_falha` ×5 e `login_bloqueado`, **sem** a senha.

## 4.9 Checklist rápido

- [ ] Registramos login (sucesso e falha), bloqueios, MFA, 403/404 suspeitos, mudança de privilégio e ações administrativas?
- [ ] Registros têm **quando, quem, de onde, o quê e resultado**, com **ID de correlação**?
- [ ] **Nenhuma senha, token, cartão ou dado pessoal completo** nos logs?
- [ ] Entradas do usuário **neutralizadas** (ou log estruturado) contra *log injection*?
- [ ] Logs **centralizados, protegidos e com retenção** definida?
- [ ] Alertas **acionáveis**, com responsável e procedimento?
- [ ] Existe um **plano de resposta a incidentes** testado?

## 4.10 Resumo

- **Sem logs não há detecção nem investigação.** Registre eventos de autenticação, autorização e ações sensíveis.
- Cada registro: **quando, quem, de onde, o quê, resultado, correlação**.
- **Nunca** registre senhas, tokens, cartões ou dados pessoais completos; **neutralize** entradas (log injection).
- **Centralize e proteja** os logs; defina retenção.
- **Monitore** com alertas **poucos e acionáveis**.
- Tenha um **processo de resposta a incidentes**: preparar, detectar, conter, erradicar, recuperar, aprender.

**Próximo:** [5. Laboratório e exercícios](05-laboratorio-e-exercicios.md)
