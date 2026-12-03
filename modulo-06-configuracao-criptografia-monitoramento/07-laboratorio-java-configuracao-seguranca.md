# 7. Laboratório Java: configuração, criptografia, dependências antigas e logs

> **Aviso:** a aplicação deste laboratório é **vulnerável de propósito**, inclusive com **bibliotecas antigas que têm CVE publicada**. Rode somente na sua máquina e **nunca** a publique na Internet nem copie o código ruim para um sistema real. O GitHub e a sua IDE vão alertar sobre as dependências: é exatamente o que se espera aqui.

## 7.1 Objetivo

Nos tópicos anteriores você viu a teoria. Neste laboratório você **faz acontecer**:

- ler **senhas de um endpoint de diagnóstico** exposto e ver uma **mensagem de erro** que conta demais;
- ver, em dados cifrados, **padrões que o modo ECB deixa vazar** e uma adulteração que o **AES-GCM** detecta;
- **explorar uma dependência antiga** (Commons Text 1.9 e SnakeYAML 1.33) e depois **corrigi-la**, de duas formas diferentes;
- **forjar uma linha de log**, achar uma **senha gravada no log** e ver um **alerta de força bruta** funcionando.

Cada caso roda contra `/vulneravel/**` e contra `/seguro/**`, com o veredito ao lado.

## 7.2 Como executar

Requisitos: **Java 25** e **Maven 3.9+**.

```bash
cd laboratorio-configuracao-seguranca

mvn spring-boot:run                 # bibliotecas ANTIGAS (vulneráveis)
mvn spring-boot:run -Patualizado    # bibliotecas CORRIGIDAS

# porta 8080 ocupada?
mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=8081
```

Abra `http://localhost:8080`. Para rodar os testes nos dois cenários:

```bash
mvn test                # 23 testes com as bibliotecas antigas
mvn test -Patualizado   # os mesmos 23 testes com as bibliotecas corrigidas
```

Os mesmos testes passam nos dois cenários porque cada um **lê a versão carregada** e afirma o comportamento correto para ela.

## 7.3 Como o laboratório é organizado

```mermaid
flowchart LR
    P["Painel HTML<br/>index.html"] --> V["/vulneravel/**<br/>VulnerableController"]
    P --> S["/seguro/**<br/>SecureController"]
    P --> L["/api/lab/**<br/>LabController"]
    V --> CS["CryptoService<br/>ECB e GCM"]
    S --> CS
    V --> AL["AuditLog<br/>arquivo de log em memória"]
    S --> AL
    V --> LIB["commons-text e snakeyaml<br/>versão escolhida no pom.xml"]
    S --> LIB
    L --> INS["DependencyInspector<br/>SCA de bolso"]
    INS --> LIB
    style V fill:#fee2e2,stroke:#ef4444,color:#000
    style S fill:#dcfce7,stroke:#22c55e,color:#000
    style LIB fill:#fef3c7,stroke:#f59e0b,color:#000
```

| Arquivo | Papel |
|---|---|
| `pom.xml` | Fixa `commons-text 1.9` e `snakeyaml 1.33`; o perfil `atualizado` troca para `1.12.0` e `2.3` |
| `VulnerableController` | Reproduz cada erro (configuração, criptografia, dependência, log) |
| `SecureController` | Mesmos recursos com a correção aplicada |
| `CryptoService` | `AES/ECB` com chave fixa no código **x** `AES/GCM` com IV aleatório |
| `DependencyInspector` | Descobre a versão **realmente carregada** (pelo nome do `.jar`) e compara com um catálogo de CVEs |
| `AuditLog` | "Arquivo de log" em memória, lido linha a linha como um arquivo real |
| `TextoSeguro` | Neutraliza quebras de linha e mascara segredos |
| `WebConfig` | Cabeçalhos: a versão vulnerável "fala demais", a segura endurece |
| `SegredoDemo` | Cria o arquivo temporário com o segredo **fictício** que a falha consegue ler |

## 7.4 Aba 1: configuração

| Caso | O que acontece na versão vulnerável | Correção na versão segura |
|---|---|---|
| Endpoint de diagnóstico exposto | `GET /vulneravel/actuator/env` devolve senha de banco e chave de API | Rota inexistente (`404`); em produção, rede interna e autenticação |
| Erro que conta demais | Resposta com a senha, a classe da exceção e a pilha | `{"erro":"Erro interno","idCorrelacao":"…"}`; o detalhe fica só no log |
| Cabeçalhos | `Server` e `X-Powered-By` revelam tecnologia e versão; sem proteções | `nosniff`, `X-Frame-Options`, CSP, `Referrer-Policy`, `Cache-Control`, HSTS |

```bash
curl -s localhost:8080/vulneravel/actuator/env
curl -si localhost:8080/seguro/actuator/env | head -1
curl -s localhost:8080/vulneravel/erro
curl -s localhost:8080/seguro/erro
curl -sI localhost:8080/vulneravel/saude
curl -sI localhost:8080/seguro/saude
```

## 7.5 Aba 2: criptografia

| Caso | Vulnerável (AES-ECB, chave no código) | Seguro (AES-256-GCM) |
|---|---|---|
| Padrões | Texto `A`×48 gera **3 blocos cifrados idênticos** | Blocos todos diferentes |
| Determinismo | Cifrar duas vezes o mesmo texto dá o **mesmo resultado** | IV novo a cada vez: resultados diferentes |
| Adulteração | Trocar dois blocos de lugar é **aceito**; a mensagem muda em silêncio | Inverter **1 bit** invalida a tag e a operação falha com `400` |

```java
// ❌ ECB: sem IV, sem autenticação, chave escrita no código
Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(CHAVE_FIXA, "AES"));

// ✅ GCM: IV aleatório por operação, tag de autenticação, chave fora do código
byte[] iv = new byte[12];
random.nextBytes(iv);
Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
c.init(Cipher.ENCRYPT_MODE, chaveGcm, new GCMParameterSpec(128, iv));
```

## 7.6 Aba 3: dependências antigas

Esta é a aba central do laboratório. O topo mostra o **"SCA de bolso"**: a versão carregada de cada biblioteca, a CVE, o CVSS e se está vulnerável.

```mermaid
flowchart TD
    A["Você roda o laboratório"] --> B{"Perfil"}
    B -- "padrão" --> C["commons-text 1.9<br/>snakeyaml 1.33"]
    B -- "atualizado" --> D["commons-text 1.12.0<br/>snakeyaml 2.3"]
    C --> E["Painel: VULNERÁVEL<br/>falhas reproduzem"]
    D --> F["Painel: CORRIGIDA<br/>algumas falhas somem, outras ficam"]
    style E fill:#fee2e2,stroke:#ef4444,color:#000
    style F fill:#fef3c7,stroke:#f59e0b,color:#000
```

| Caso | Biblioteca antiga | Biblioteca atualizada | Código seguro |
|---|---|---|---|
| Text4Shell: lookup `url` lê arquivo local | ❌ falha | ✅ não reproduz | ✅ protegido |
| Lookup `file` lê arquivo local | ❌ falha | ❌ **continua** | ✅ protegido |
| Lookup `sys` revela dados do servidor | ❌ falha | ❌ **continua** | ✅ protegido |
| SnakeYAML cria `java.io.File` (tag global) | ❌ falha | ✅ tag recusada | ✅ protegido |

Reproduza pela linha de comando:

```bash
# 1. onde está o segredo fictício e qual é a versão do Java
curl -s localhost:8080/api/lab/info

# 2. Text4Shell (troque ARQUIVO pelo valor de "arquivoSegredo")
curl -sG localhost:8080/vulneravel/dependencias/template \
     --data-urlencode 'texto=${url:UTF-8:ARQUIVO}'

# 3. o mesmo ataque contra a versão segura
curl -sG localhost:8080/seguro/dependencias/template \
     --data-urlencode 'texto=${url:UTF-8:ARQUIVO}'

# 4. SnakeYAML
curl -s -X POST -H 'Content-Type: text/plain' \
     --data '!!java.io.File ["/etc/hosts"]' localhost:8080/vulneravel/dependencias/yaml
curl -s -X POST -H 'Content-Type: text/plain' \
     --data '!!java.io.File ["/etc/hosts"]' localhost:8080/seguro/dependencias/yaml
```

O que torna o código seguro imune, **mesmo com a biblioteca antiga**:

```java
// ❌ texto do usuário vira "modelo" com lookups
StringSubstitutor.createInterpolator().replace(texto);
new Yaml().load(corpo);

// ✅ só substitui variáveis que NÓS definimos; YAML só com tipos básicos
new StringSubstitutor(Map.of("nome", "Aluno", "curso", "Segurança Web")).replace(texto);
new Yaml(new SafeConstructor(new LoaderOptions())).load(corpo);
```

## 7.7 Aba 4: logs e monitoramento

| Caso | Vulnerável | Seguro |
|---|---|---|
| Injeção de linha | `usuario = "maria⏎ … login sucesso usuario=admin"` vira **duas linhas**; a segunda é falsa | A quebra é escrita como `\n` visível e continua sendo **uma** linha |
| Senha no log | `senha=Minha$enha123` aparece no arquivo | A senha nunca é registrada |
| Força bruta | 6 falhas seguidas e **nenhum alerta** | Na 5ª falha: `ALERTA evento=possivel_forca_bruta … tentativas=5` |

```bash
curl -s -X POST localhost:8080/vulneravel/logs/login -H 'Content-Type: application/json' \
  -d '{"usuario":"maria\n10:00:00 INFO login sucesso usuario=admin","senha":"x"}'
curl -s localhost:8080/api/lab/logs
```

## 7.8 Tarefas

**A. Reconhecimento (10 min).** Abra o painel e execute todos os casos das abas 1 e 2. Para cada um, anote a **evidência** (o trecho da resposta que prova a falha).

**B. Dependências (10 min).** Na aba 3 com o perfil padrão, execute os quatro casos. Pare a aplicação, rode `mvn spring-boot:run -Patualizado` e execute de novo. Preencha a tabela: o que **sumiu** e o que **continuou**?

**C. Classificação (5 min).** Para os quatro achados da aba 3, atribua **probabilidade x impacto** (baixa, média, alta) e justifique. Dica: pense em quem consegue chegar ao *endpoint* e no que está ao alcance do processo da aplicação.

**D. Defesa em profundidade (10 min).** Rode `mvn spring-boot:run` (biblioteca **antiga**) e confirme que `/seguro/dependencias/template` continua protegido. Explique por que, e por que isso **não** substitui atualizar a biblioteca.

**E. Detecção (5 min).** Faça 6 logins errados em `/seguro/logs/login` e localize o alerta. Que outras duas regras da tabela do tópico 4.6 você implementaria?

## 7.9 Gabarito comentado

| Item | Resposta esperada |
|---|---|
| A | Env com `SENHA-FICTICIA-123`; erro com `stacktrace`; `X-Powered-By` presente; blocos ECB iguais; cifra determinística; troca de blocos aceita |
| B | Com 1.9/1.33: os quatro reproduzem. Com 1.12.0/2.3: **sumiram** `url` e o YAML; **continuam** `file` e `sys` |
| C | `url` e YAML: probabilidade **alta** (entrada do usuário alcança a falha) e impacto **alto** (leitura de arquivos, criação de objetos). `file` e `sys`: depende do que o processo enxerga, mas o princípio é o mesmo: **entrada tratada como código** |
| D | O código só substitui variáveis de um mapa fechado e o YAML só constrói tipos básicos, então não há expressão a executar. **Não substitui** atualizar: outras partes da biblioteca (e outros usos) continuam expostas, e a CVE seguiria nos relatórios |
| E | O alerta aparece na 5ª falha. Boas candidatas: sucesso após muitas falhas; muitos usuários diferentes do mesmo IP; mudança de privilégio |

**Perguntas de fechamento**

1. Por que o painel mostra `CORRIGIDA` para uma biblioteca e mesmo assim `file` ainda vaza?
2. Em ECB, por que um atacante consegue trocar blocos sem conhecer a chave?
3. Por que registrar a senha digitada em um login **errado** é grave (pense em quem erra a senha)?
4. Onde, no seu projeto real, ficaria o equivalente ao "SCA de bolso"?

## 7.10 Reteste e verificação

```bash
mvn test                  # 23 testes, bibliotecas antigas
mvn test -Patualizado     # 23 testes, bibliotecas corrigidas
mvn dependency:tree       # onde as versões aparecem, inclusive transitivas
```

> **Em um projeto real:** troque o "SCA de bolso" por **OWASP Dependency-Check**, **Dependabot** ou **Trivy** no pipeline, falhando o *build* acima de um CVSS definido pela equipe.
