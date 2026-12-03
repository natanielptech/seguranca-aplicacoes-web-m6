# 1. Configuração segura

## 1.1 Por que configuração é segurança?

Parte relevante das invasões não explora um bug no código: explora algo **mal configurado**: painel de administração aberto, senha padrão, modo de depuração ligado, bucket público, chave no repositório. Na lista da OWASP isso aparece como **Security Misconfiguration**.

```text
Mesmo código + configuração diferente = risco diferente
```

```mermaid
flowchart LR
    C["Mesmo código"] --> D["Configuração de desenvolvimento"]
    C --> P["Configuração de produção"]
    D --> D1["Console do banco aberto<br/>Erros com pilha<br/>Logs em DEBUG<br/>Senhas de teste"]
    P --> P1["Console desligado<br/>Erros genéricos<br/>Logs mínimos<br/>Segredos no cofre"]
    style D1 fill:#fee2e2,stroke:#ef4444,color:#000
    style P1 fill:#dcfce7,stroke:#22c55e,color:#000
```

## 1.2 Desenvolvimento x produção

Em desenvolvimento queremos **conveniência**; em produção, **mínima exposição**.

| Item | Desenvolvimento (aceitável) | Produção (obrigatório) |
|---|---|---|
| Modo debug / logs detalhados | Ligado | **Desligado** |
| Página de erro | Com pilha e mensagem | **Genérica** (detalhe só no log) |
| Console do banco (H2, phpMyAdmin) | Ligado | **Desligado ou inacessível** |
| Banco | H2 em memória | Banco gerenciado, com rede restrita |
| Usuário do banco | Administrador | **Conta com privilégio mínimo** |
| Dados | Fictícios | Reais, protegidos |
| Senhas e chaves | De teste | Geradas, **fora do código**, com rotação |
| HTTPS | Opcional | **Obrigatório** |
| Documentação interativa (Swagger) e endpoints de gestão (Actuator) | Abertos | **Fechados ou autenticados** |
| Contas e senhas padrão | Existem | **Removidas ou trocadas** |

Regra de ouro: **o mesmo artefato** (o mesmo `.jar`) roda nos dois ambientes; **só a configuração externa muda**.

## 1.3 Spring Boot: perfis e propriedades de produção

Arquivos por perfil: `application.properties` (comum), `application-dev.properties`, `application-prod.properties`. O perfil é escolhido de fora do código:

```bash
java -jar app.jar --spring.profiles.active=prod
# ou: SPRING_PROFILES_ACTIVE=prod
```

Exemplo de `application-prod.properties`:

```properties
# ✅ Erros genéricos: nunca devolver mensagem, pilha ou detalhes de validação
server.error.include-message=never
server.error.include-stacktrace=never
server.error.include-binding-errors=never

# ✅ Console do H2 desligado
spring.h2.console.enabled=false

# ✅ Logs sem SQL e sem DEBUG
logging.level.root=INFO
logging.level.org.springframework.jdbc.core=WARN

# ✅ Cookie de sessão
server.servlet.session.cookie.secure=true
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.same-site=lax

# ✅ Endpoints de gestão: expor o mínimo
management.endpoints.web.exposure.include=health
management.endpoint.health.show-details=never
```

> O `application.properties` dos laboratórios tem `spring.h2.console.enabled=true` e `logging.level...=DEBUG` **só porque é aula**.

### Outros pontos em Spring

- `spring-boot-devtools` não deve ir para produção (o Boot o desativa em jar empacotado, mas **não dependa disso**: marque como `optional`/`runtime` de desenvolvimento).
- Documentação (Swagger/OpenAPI) e `/actuator/**`: exigir autenticação ou desabilitar.
- `Server`/`X-Powered-By` não devem revelar tecnologia e versão (no laboratório, os valores são **simulados** na versão vulnerável).

## 1.4 Segredos fora do código

**Segredos**: senhas de banco, chaves de API, tokens, segredos de assinatura (JWT), chaves de criptografia, credenciais de nuvem.

### O problema

```properties
# ❌ application.properties versionado no Git
spring.datasource.password=Pr0d#2024
aws.secret-key=AKIA...
jwt.secret=minha-chave
```

Quem vê o repositório (colega, ex-colaborador, repositório público por engano, backup, log de CI) vê os segredos.

```mermaid
flowchart LR
    subgraph ERRADO["❌ Segredo no repositório"]
        direction LR
        A1["Pessoa desenvolvedora"] --> A2["application.properties<br/>com a senha"]
        A2 --> A3["Git, histórico,<br/>forks e clones"]
        A3 --> A4["Qualquer pessoa<br/>com acesso ao repositório"]
    end
    subgraph CERTO["✅ Segredo fora do código"]
        direction LR
        B1["Cofre de segredos<br/>Vault, KMS, gerenciador da nuvem"] --> B2["Variável de ambiente<br/>injetada no deploy"]
        B2 --> B3["Aplicação lê<br/>em tempo de execução"]
    end
```

### Onde eles ficam

| Opção | Uso |
|---|---|
| **Variáveis de ambiente** | Simples e comum: `spring.datasource.password=${DB_PASSWORD}` |
| **Gerenciador de segredos** (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager) | Rotação, auditoria e controle de acesso |
| **Segredos do orquestrador** (Kubernetes Secrets, Docker secrets) | Injeta como variável ou arquivo; proteja o acesso ao cluster |
| **Segredos do CI/CD** (GitHub Actions Secrets) | Para build e deploy |

```properties
# ✅ referencia a variável; o valor NÃO está no repositório
spring.datasource.url=${DB_URL}
spring.datasource.username=${DB_USER}
spring.datasource.password=${DB_PASSWORD}
```

Além disso:

- `.gitignore` para `.env`, `application-local.properties`, chaves (`*.pem`, `*.key`).
- Um arquivo de **exemplo** sem valores (`.env.example`) vai para o repositório; o real não.
- **Segredos diferentes por ambiente** (o de teste não abre a produção).
- **Rotação** periódica e **revogação** imediata em caso de suspeita.

### Se um segredo vazou

> **Apagar o arquivo e fazer novo commit NÃO resolve:** o segredo continua no **histórico** do Git (e em *forks*, caches, clones).

```text
1. REVOGAR / TROCAR o segredo imediatamente (é o passo que importa)
2. Verificar nos logs do serviço se foi usado indevidamente
3. Remover do histórico (git filter-repo / BFG), se necessário, mas sem confiar nisso
4. Corrigir a causa (variável de ambiente, .gitignore, revisão)
5. Prevenir: varredura automática de segredos
```

```mermaid
flowchart TD
    V["Segredo vazou"] --> R["1. Revogar e trocar<br/>agora"]
    R --> L["2. Conferir nos logs<br/>se foi usado"]
    L --> H["3. Limpar o histórico<br/>se necessário"]
    H --> C["4. Corrigir a causa"]
    C --> P["5. Prevenir<br/>varredura automática"]
    style R fill:#fee2e2,stroke:#ef4444,color:#000
```

Ferramentas de detecção: **Gitleaks**, **TruffleHog**, **GitHub secret scanning**, *hooks* de pré-commit.

> Os laboratórios têm senhas de teste no código (`Adm!n#2024`, `abc123`). Em um sistema real, **nunca** use senhas de exemplo; e nunca reaproveite uma senha real em exemplos.

## 1.5 Menor privilégio

Cada conta, serviço e processo deve ter **apenas** o acesso de que precisa, **somente** pelo tempo necessário.

| Onde | Prática |
|---|---|
| **Banco de dados** | Usuário da aplicação só com `SELECT/INSERT/UPDATE` nas tabelas necessárias; sem `DROP`, sem acesso a outros esquemas. Conta separada para migrações |
| **Sistema operacional** | A aplicação **não** roda como `root`/Administrador |
| **Contêineres** | Usuário não-root, sistema de arquivos somente leitura quando possível |
| **Nuvem** | Papéis (IAM) com permissões mínimas por serviço; sem chaves de administrador no aplicativo |
| **Pessoas** | Acesso à produção restrito e auditado; contas individuais (não compartilhadas); revisão periódica |
| **Contas de serviço e tokens** | Escopos mínimos e validade curta |

Ligação com o módulo 2: um SQL Injection em uma conta de **administrador** do banco é muito pior do que em uma conta restrita.

## 1.6 Cabeçalhos de segurança e cookies

Já vistos no módulo 4. Em produção, configure e **confirme** que estão presentes:

| Cabeçalho | Função |
|---|---|
| `Strict-Transport-Security` | Força HTTPS |
| `Content-Security-Policy` | Limita de onde scripts podem vir (mitiga XSS) |
| `X-Content-Type-Options: nosniff` | Impede adivinhação do tipo de conteúdo |
| `X-Frame-Options` / `frame-ancestors` | Evita embutir o site em *iframes* (clickjacking) |
| `Referrer-Policy` | Controla o que vaza na origem da navegação |
| `Cache-Control: no-store` | Em respostas com dados sensíveis |

Cookies de sessão: `HttpOnly`, `Secure` (em HTTPS) e `SameSite`. No Spring Security, vários desses cabeçalhos já vêm por padrão: **verifique, não suponha**.

## 1.7 Como verificar (reteste)

```bash
# cabeçalhos e vazamento de tecnologia
curl -sI https://app.exemplo.com | grep -i 'strict-transport\|content-security\|server\|x-powered'

# tentativas de abrir o que não deveria estar acessível
curl -s -o /dev/null -w '%{http_code}\n' https://app.exemplo.com/h2-console
curl -s -o /dev/null -w '%{http_code}\n' https://app.exemplo.com/actuator/env
curl -s -o /dev/null -w '%{http_code}\n' https://app.exemplo.com/swagger-ui.html

# provocar um erro e conferir se há pilha na resposta
curl -s -X POST https://app.exemplo.com/api/pedidos -H 'Content-Type: application/json' -d '{'
```

Resultado esperado: `404`/`401`/`403` nos três primeiros e **erro genérico** no último. Use essas verificações também em **seu pipeline**.

## 1.8 Checklist rápido

- [ ] Perfil de produção separado e ativado de fora do código?
- [ ] Debug, console do banco, Swagger e Actuator fechados?
- [ ] Erros genéricos (sem pilha e sem mensagem interna)?
- [ ] Nenhum segredo no repositório (nem no histórico)?
- [ ] Segredos por ambiente, com rotação?
- [ ] Banco e serviços com menor privilégio; aplicação fora do `root`?
- [ ] HTTPS, cabeçalhos e cookies de segurança conferidos?
- [ ] Contas e senhas padrão removidas?

## 1.9 Resumo

- Muitos incidentes vêm de **configuração**, não de bug de código.
- **Dev ≠ produção**: desligue debug, console do banco, documentação e erros detalhados.
- **Segredos fora do código** (variáveis de ambiente/gerenciador); se vazar, **revogue**: apagar o commit não basta.
- **Menor privilégio** para banco, SO, nuvem e pessoas.
- Confirme **cabeçalhos e cookies** em produção, e automatize essa verificação.

**Próximo:** [2. Proteção de dados e criptografia](02-protecao-de-dados-e-criptografia.md)
