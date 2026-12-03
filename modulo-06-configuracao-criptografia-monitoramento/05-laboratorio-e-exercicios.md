# 5. Laboratório e exercícios

> Esta atividade é uma **revisão didática**: você analisa arquivos de exemplo (reproduzidos abaixo) e propõe correções. Não é preciso instalar nada. Se quiser, aplique as correções em uma cópia de um dos laboratórios dos módulos anteriores.

## 5.1 Atividade prática: revisar a aplicação "Loja Segura"

A equipe da "Loja Segura" pediu uma **revisão rápida** antes de ir para produção. Você recebeu os trechos abaixo. Encontre os problemas, **classifique o risco** (probabilidade x impacto) e proponha a correção. O ciclo é o mesmo do curso:

```text
1. ENCONTRAR → 2. ENTENDER → 3. CLASSIFICAR → 4. CORRIGIR → 5. VERIFICAR
```

```mermaid
flowchart LR
    A["1. Encontrar"] --> B["2. Entender"]
    B --> C["3. Classificar<br/>probabilidade x impacto"]
    C --> D["4. Corrigir"]
    D --> E["5. Verificar"]
```

### Arquivo 1: `src/main/resources/application.properties` (versionado no Git)

```properties
spring.datasource.url=jdbc:postgresql://db.interno:5432/loja
spring.datasource.username=postgres
spring.datasource.password=Pr0d#2024!
jwt.secret=minha-chave-secreta
pagamento.api-key=CHAVE-DE-PRODUCAO-FICTICIA-0000

spring.h2.console.enabled=true
server.error.include-stacktrace=always
server.error.include-message=always
management.endpoints.web.exposure.include=*
logging.level.root=DEBUG
logging.level.org.springframework.jdbc.core=DEBUG
```

### Arquivo 2: `pom.xml` (trecho)

```xml
<dependency>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-core</artifactId>
  <version>2.14.1</version>
</dependency>
<dependency>
  <groupId>com.exemplo</groupId>
  <artifactId>relatorios-lib</artifactId>
  <version>LATEST</version>
</dependency>
```

### Arquivo 3: `LoginController.java` (trecho)

```java
@PostMapping("/login")
public ResponseEntity<?> login(@RequestBody LoginRequest req) {
    Optional<User> user = repo.findByName(req.username());
    if (user.isEmpty() || !encoder.matches(req.password(), user.get().hash())) {
        return ResponseEntity.status(401).body("Usuário ou senha inválidos");
    }
    return ResponseEntity.ok(criarSessao(user.get()));
}

@GetMapping("/admin/usuarios")
public List<UserView> usuarios(HttpSession session) {
    UserView u = (UserView) session.getAttribute("usuario");
    if (!"ADMIN".equals(u.role())) throw new AccessDeniedException("negado");
    return repo.listar();
}
```

### Arquivo 4: `GlobalExceptionHandler.java` (trecho)

```java
@ExceptionHandler(Exception.class)
public ResponseEntity<String> erro(Exception ex) {
    return ResponseEntity.status(500).body(ex.toString() + "\n" + Arrays.toString(ex.getStackTrace()));
}
```

### Arquivo 5: trecho do `log` real da aplicação

```text
2026-12-03 10:01:12 INFO  Login usuario=maria senha=abc123 ip=10.0.0.5
2026-12-03 10:01:40 DEBUG Requisição POST /api/pagamento corpo={"cartao":"4111111111111111","cvv":"123"}
2026-12-03 10:02:05 INFO  Token emitido: <token-jwt-completo-aqui>
```

---

## 5.2 Tarefas

Para **cada problema** que você encontrar, preencha:

| # | Arquivo | Problema | Risco (P x I) | Correção | Como verificar |
|---|---|---|---|---|---|
| 1 | | | | | |

Resolva em quatro frentes (é o que o módulo pede):

1. **Um segredo exposto em configuração.** Quais segredos aparecem? O que fazer com eles **agora** (e não só no código)?
2. **Uma dependência desatualizada.** Qual é a vulnerável e qual é arriscada por outro motivo? Como você **detecta** e **prioriza**?
3. **Um evento de segurança sem registro.** Que eventos do `LoginController` deveriam gerar log? Escreva as linhas de log.
4. **Uma mensagem de erro com informação excessiva.** Onde ela está, o que vaza e como corrigir?

**Bônus:** o Arquivo 5 mostra logs reais. Liste **tudo** o que não deveria estar lá.

---

## 5.3 Exercícios conceituais

1. Cite cinco itens que devem ser **diferentes** entre desenvolvimento e produção.
2. Um desenvolvedor apagou do repositório um arquivo com a senha do banco e fez novo commit. O problema está resolvido? Explique e diga o que fazer.
3. Por que o mesmo `.jar` deve rodar em todos os ambientes, mudando só a configuração?
4. Qual a diferença entre **hash**, **HMAC**, **criptografia simétrica** e **assimétrica**? Dê um uso para cada um.
5. Por que "criptografar" senhas é um erro? E por que Base64 não protege nada?
6. Para que serve o **IV** no AES-GCM e o que acontece se for reutilizado?
7. Criptografia **em repouso** (disco/banco) protege contra SQL Injection? Justifique.
8. O que é uma dependência **transitiva** e por que ela importa para a segurança?
9. O que é **SBOM**? E CVE? E CVSS? Qual a relação entre eles?
10. Dois alertas: (A) CVSS 9,8 em uma biblioteca usada só em um sistema interno sem uso da função afetada; (B) CVSS 7,5 em um componente exposto à Internet com exploração pública. Qual corrigir primeiro? Por quê?
11. O que é **typosquatting** e como se defender?
12. Quais eventos de **autenticação e autorização** você registraria? Cite seis.
13. Por que **não registrar** senhas, nem as **erradas**?
14. O que é *log injection* e como mitigar?
15. Cite três regras de **alerta** e o que cada uma pode indicar.
16. Quais as etapas de resposta a incidentes? Qual delas costuma ser esquecida?

---

## 5.4 Gabarito

### Atividade prática

**Arquivo 1 (`application.properties`)**

| Problema | Risco | Correção | Verificação |
|---|---|---|---|
| Senha do banco, `jwt.secret` e chave de API de **produção** no repositório | **Crítico** (probabilidade alta, impacto alto) | **Revogar/trocar agora** todos os segredos (a chave de pagamento de **produção** inclusive); passar a ler de variáveis de ambiente/cofre (`${DB_PASSWORD}`); `.gitignore`; varredura (Gitleaks) | `git log -p` sem segredos novos; varredura limpa; o serviço antigo recusa a credencial antiga |
| `jwt.secret` curto e previsível | Alto | Segredo longo e aleatório (≥ 256 bits), por ambiente, com rotação | Tamanho e origem conferidos |
| Usuário `postgres` (administrador) | Alto | Usuário próprio com privilégio mínimo | `\du` no banco |
| `spring.h2.console.enabled=true` | Alto (se acessível) | `false` em produção (perfil `prod`) | `GET /h2-console` → 404 |
| `include-stacktrace=always` / `include-message=always` | Médio | `never` | Provocar erro: resposta genérica |
| `exposure.include=*` (Actuator inteiro) | **Alto** (`/env`, `/heapdump`, `/beans`) | Expor só `health`, autenticar o resto | `GET /actuator/env` → 401/404 |
| `logging.level.root=DEBUG` e SQL em DEBUG | Médio | `INFO`/`WARN` | Console sem SQL nem parâmetros |

**Arquivo 2 (`pom.xml`)**

| Problema | Risco | Correção | Verificação |
|---|---|---|---|
| `log4j-core 2.14.1` é vulnerável ao **Log4Shell** (CVE-2021-44228, CVSS 10) | **Crítico** | Subir para versão corrigida (ou remover/usar o logging do Spring Boot) | `mvn dependency:tree`; `dependency-check:check` passa |
| `LATEST` em `relatorios-lib` | Médio (build não reproduzível; risco de cadeia de suprimentos) | Fixar versão (e verificar origem/checksum) | Versão fixa no `pom.xml` |

Como detectar: SCA no pipeline (Dependency-Check, Dependabot) e `mvn dependency:tree`. Priorizar: crítico + exploração pública + exposto = **hoje**.

**Arquivo 3 (`LoginController`): eventos sem registro**

Faltam logs de: login **com falha**, login **com sucesso**, **bloqueio** por tentativas, **acesso negado** a `/admin/usuarios`. Exemplo:

```java
audit.warn("evento=login_falha usuario={} ip={}", seguro(req.username()), ip);
audit.info("evento=login_sucesso usuarioId={}", user.id());
audit.warn("evento=acesso_negado usuarioId={} recurso=/admin/usuarios", u.id());
```

Observação extra: se `u` for `null` (sem login) o código lança `NullPointerException`; deve devolver `401`.

**Arquivo 4 (`GlobalExceptionHandler`)**: devolve `ex.toString()` e a **pilha** ao cliente: vaza classes, caminhos e detalhes internos. Correção: resposta genérica (`"Erro interno"`) e detalhe **só no log**:

```java
log.error("Erro inesperado", ex);
return ResponseEntity.status(500).body(Map.of("erro", "Erro interno"));
```

**Arquivo 5 (bônus):** senha em texto puro no log (`senha=abc123`); **corpo com número de cartão e CVV**; **token** completo. Corrigir: não registrar senha; mascarar/omitir dados de cartão (e jamais o CVV); registrar apenas um identificador do token; tirar o `DEBUG` da produção. Os três vazam credenciais ou dados regulados a **qualquer pessoa com acesso ao log**.

### Exercícios conceituais

1. Debug, página de erro, console do banco, banco/usuário do banco, segredos, HTTPS, Swagger/Actuator, dados (fictícios x reais).
2. Não. O segredo continua no **histórico** do Git (e em clones/forks). Revogar/trocar, verificar uso indevido, limpar o histórico se necessário e prevenir com variáveis/varredura.
3. Para testar o que será implantado: se o artefato mudasse entre ambientes, você não testaria o que vai para produção. Configuração é externa e separada do código.
4. Hash: integridade/senhas; HMAC: autenticar mensagens/tokens; simétrica (AES-GCM): dados a recuperar; assimétrica: troca de chaves, assinatura, TLS.
5. Quem tem a chave lê **todas** as senhas; senha só precisa ser conferida (hash). Base64 é **codificação**, reversível sem chave.
6. Garante que a mesma entrada não gere o mesmo cifrado. No GCM, reutilizar o IV com a mesma chave **quebra** a confidencialidade e a autenticidade.
7. Não. Na SQL Injection, a consulta é feita **pela aplicação**, que o banco decifra de forma transparente. A cifra em repouso protege contra perda de disco/backup.
8. É a dependência de uma dependência. A falha pode estar em algo que você nunca declarou (como o Log4j dentro de outra biblioteca).
9. SBOM: lista dos componentes. CVE: identificador de uma falha pública. CVSS: nota de gravidade (0–10). O SBOM permite **cruzar** os componentes com as CVEs e priorizar pelo CVSS e pelo contexto.
10. **B**. Exposição à Internet e exploração pública elevam o risco real; em A, a função afetada não é usada e o sistema é interno (agendar).
11. Pacote malicioso com nome parecido com o de uma biblioteca popular. Defesa: conferir o nome/`groupId` e a página oficial, preferir pacotes mantidos, repositório interno com prioridade, SCA.
12. Login ok/falha, bloqueio, MFA, logout, acesso negado, mudança de privilégio, troca de senha, ação administrativa.
13. Porque quem erra a senha costuma digitar uma senha **quase certa** (ou a de outro serviço), e o log é lido por muita gente e sistema.
14. Dado do usuário com quebra de linha forja entradas falsas no log. Mitigar: neutralizar `\r\n`, e usar logs **estruturados**.
15. Ex.: ≥ 10 falhas de login por IP/5 min (força bruta); sequência de `/pedidos/{id}` com 403/404 (varredura de IDOR); login de admin fora do horário (uso indevido).
16. Preparar, detectar, analisar, conter, erradicar, recuperar, aprender. Costuma-se esquecer **preparar** (plano e contatos) e **aprender** (pós-incidente).

## 5.5 Entrega: relatório de revisão

```markdown
# Revisão de segurança: Loja Segura

## Resumo
- Críticos: N · Altos: N · Médios: N

## Achado 1: <título>
- **Arquivo:** ...
- **Descrição:** ...
- **Risco:** probabilidade x impacto → <classificação>
- **Correção proposta:** ...
- **Como verificar:** ...
```

## 5.6 Critérios de autoavaliação

- [ ] Encontrei os **segredos** e propus **revogar**, não só mover?
- [ ] Priorizei dependências por **severidade, exposição e exploração**?
- [ ] Registrei os eventos de **autenticação e autorização** sem dados sensíveis?
- [ ] Os erros devolvem mensagem **genérica** e o detalhe vai para o **log**?
- [ ] Cada achado tem **risco**, **correção** e **verificação**?

**Próximo:** [6. Resumo e glossário](06-resumo-e-glossario.md)

## 5.7 Parte opcional: laboratório Java

Depois da revisão em papel, **veja os mesmos problemas acontecendo** em uma aplicação de verdade: o [laboratório Java do módulo](07-laboratorio-java-configuracao-seguranca.md) tem bibliotecas antigas com CVE, criptografia ECB x GCM, endpoints de diagnóstico expostos e logs forjáveis, sempre com a versão vulnerável ao lado da segura.
