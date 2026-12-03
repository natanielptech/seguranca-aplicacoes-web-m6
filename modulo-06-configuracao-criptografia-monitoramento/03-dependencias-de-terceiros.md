# 3. Dependências de terceiros

## 3.1 O código que você não escreveu

Uma aplicação Spring Boot típica tem **dezenas de dependências diretas** e **centenas de transitivas** (as dependências das dependências). Você é responsável pela segurança de **todas** elas, porque executam **dentro** da sua aplicação, com as mesmas permissões.

```text
Seu código  (5%)
   +
Bibliotecas e frameworks  (95%)
```

Na OWASP: **Vulnerable and Outdated Components** (componentes vulneráveis e desatualizados) e, mais recentemente, **Software Supply Chain Failures** (falhas na cadeia de suprimentos).

Casos que ficaram conhecidos:

| Caso | O que aconteceu |
|---|---|
| **Equifax (2017)** | Falha conhecida e **já corrigida** no Apache Struts (CVE-2017-5638) não foi atualizada a tempo: vazamento de dados de milhões de pessoas |
| **Log4Shell (2021)** | Falha crítica no Log4j (CVE-2021-44228): execução remota de código via uma simples linha de log. Quase toda empresa Java teve de descobrir **se e onde** usava Log4j |
| **Pacotes maliciosos** | Pacotes com nome parecido (*typosquatting*), ou contas de mantenedores comprometidas, publicando versões com código malicioso |

## 3.2 Dependências diretas e transitivas

```text
sua-aplicacao
 ├── spring-boot-starter-webmvc          (direta)
 │    └── spring-webmvc, jackson, tomcat… (transitivas)
 └── owasp-java-html-sanitizer           (direta)
      └── guava, …                        (transitivas)
```

Uma falha pode estar em uma biblioteca que **você nunca declarou**. Por isso é preciso **enxergar a árvore completa**:

```bash
mvn dependency:tree                       # árvore completa
mvn dependency:tree -Dincludes=org.apache.logging.log4j   # "usamos o log4j? de onde vem?"
```

Exemplo de como uma falha chega até você por um caminho que você nunca escolheu:

```mermaid
flowchart TD
    APP["Sua aplicação"] --> S["spring-boot-starter-webmvc<br/>direta"]
    APP --> L["biblioteca-x<br/>direta"]
    S --> J["jackson, tomcat<br/>transitivas"]
    L --> T["biblioteca-y<br/>transitiva"]
    T --> V["biblioteca-z 1.2<br/>transitiva com CVE crítica"]
    style V fill:#fee2e2,stroke:#ef4444,color:#000
```

## 3.3 Inventário: saber o que você usa

Sem inventário, você descobre que usa uma biblioteca vulnerável **pela notícia**. Mantenha:

| Item | Como |
|---|---|
| **Lista de dependências** com versões | `pom.xml`/`build.gradle` + árvore completa |
| **SBOM** (*Software Bill of Materials*) | Lista formal de componentes, em formato padrão (**CycloneDX** ou **SPDX**), gerada no build |
| **Dono** de cada aplicação | Alguém responsável por atualizar |
| **Onde roda** | Para saber o que corrigir primeiro |

```bash
# SBOM CycloneDX com Maven
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
```

## 3.4 Como saber se uma versão tem falha

Falhas públicas recebem um identificador **CVE** (por exemplo, `CVE-2021-44228`) e uma nota **CVSS** de 0 a 10.

| CVSS | Severidade |
|---:|---|
| 0,1 – 3,9 | Baixa |
| 4,0 – 6,9 | Média |
| 7,0 – 8,9 | Alta |
| 9,0 – 10,0 | **Crítica** |

Fontes: **NVD** (<https://nvd.nist.gov/>), **GitHub Advisory Database**, avisos dos fabricantes (por exemplo, Spring Security Advisories).

Ferramentas de **análise de composição de software (SCA)** cruzam seu inventário com essas bases:

| Ferramenta | Observação |
|---|---|
| **OWASP Dependency-Check** | Gratuita; plugin Maven/Gradle |
| **Dependabot** (GitHub) | Alertas e **PRs automáticos** de atualização |
| **Renovate** | Atualizações automáticas, configurável |
| **Snyk**, **Trivy**, **Grype** | Também analisam contêineres e imagens |
| **`mvn versions:display-dependency-updates`** | Lista versões mais novas disponíveis |

```bash
mvn org.owasp:dependency-check-maven:check          # falha o build se achar CVE acima do limite
```

```xml
<!-- falhar o build para CVSS >= 7 -->
<plugin>
  <groupId>org.owasp</groupId>
  <artifactId>dependency-check-maven</artifactId>
  <configuration><failBuildOnCVSS>7</failBuildOnCVSS></configuration>
</plugin>
```

## 3.5 Priorizar: nem todo alerta tem a mesma urgência

Centenas de alertas paralisam a equipe. Priorize pelo **risco real**:

| Pergunta | Se a resposta for "sim", a urgência sobe |
|---|---|
| A severidade (CVSS) é **alta/crítica**? | ✔ |
| Existe **exploração pública** ou ataque em andamento? (consulte o catálogo **CISA KEV** e a pontuação **EPSS**) | ✔✔ |
| A **função vulnerável** é de fato usada pela minha aplicação? | ✔ |
| A aplicação é **exposta à Internet**? | ✔ |
| Ela trata **dados sensíveis**? | ✔ |
| Há **correção** disponível? | Atualize. Se não: mitigação (desativar o recurso, regra de WAF) |

```text
Crítica + exploração ativa + exposta à Internet → corrigir HOJE
Média + função não usada + sistema interno      → agendar
```

```mermaid
flowchart TD
    A["Alerta de CVE"] --> B{"Há exploração pública?<br/>CISA KEV ou EPSS alto"}
    B -- Sim --> C{"Exposta à Internet<br/>ou trata dado sensível?"}
    B -- Não --> D{"A função vulnerável<br/>é usada?"}
    C -- Sim --> U["Corrigir hoje<br/>e acionar o plano de emergência"]
    C -- Não --> W["Corrigir nesta semana"]
    D -- Sim --> W
    D -- Não --> M["Agendar e documentar<br/>a decisão"]
    style U fill:#fee2e2,stroke:#ef4444,color:#000
    style W fill:#fef3c7,stroke:#f59e0b,color:#000
    style M fill:#dcfce7,stroke:#22c55e,color:#000
```

## 3.6 Atualizar com segurança

- **Atualize com frequência e em passos pequenos:** pular três anos de versões é muito mais arriscado do que atualizar um pouco a cada mês.
- **Versões sem suporte** (*end-of-life*) **não recebem correção**: planeje a migração (por exemplo, versões antigas do Spring Boot, do Java ou do Tomcat).
- **Spring Boot:** o *BOM* gerencia as versões compatíveis de centenas de bibliotecas; atualizar o Spring Boot costuma resolver vários alertas de uma vez. Evite **fixar** versões antigas de bibliotecas que o BOM já gerencia.
- **Testes automatizados** dão segurança para atualizar (você viu como os testes dos laboratórios protegem as correções).
- **Remova o que não usa:** dependência que não existe não tem CVE.
- Tenha um **processo de emergência** para correções críticas (como no Log4Shell).

O ciclo que mantém as dependências saudáveis é contínuo, não um evento:

```mermaid
flowchart LR
    I["Inventariar<br/>SBOM"] --> D["Detectar<br/>SCA, Dependabot"]
    D --> P["Priorizar<br/>risco real"]
    P --> A["Atualizar<br/>em passos pequenos"]
    A --> T["Testar<br/>suíte automatizada"]
    T --> I
```

## 3.7 Origem e integridade dos pacotes

Cadeia de suprimentos: o ataque não vem do seu código, vem do que você **baixa**.

| Risco | Defesa |
|---|---|
| **Typosquatting** (nome parecido) | Conferir o nome exato, o `groupId` e a página oficial antes de adicionar |
| **Pacote ou conta comprometida** | Preferir bibliotecas mantidas e populares; verificar histórico de versões |
| **Confusão de dependência** (pacote público com o nome de um pacote **interno**) | Repositório interno com prioridade; reservar o nome do `groupId` |
| **Download adulterado** | **Checksums** e **assinaturas** (o Maven Central exige assinatura PGP; use verificação) |
| **Repositórios não confiáveis** | Só repositórios necessários e com **HTTPS** |
| **Versões flutuantes** (`LATEST`, `1.+`) | **Fixar versões**; usar *lockfiles* quando existirem |
| **Scripts de instalação** executando código | Revisar; em npm, considerar `--ignore-scripts` em ambientes sensíveis |
| **Imagens de contêiner** | Imagens base oficiais e enxutas, com varredura (Trivy) |
| **Pipeline de build** | Acesso restrito, segredos protegidos, builds reproduzíveis |

```xml
<!-- ❌ versão flutuante: o build de amanhã pode trazer código diferente -->
<version>LATEST</version>

<!-- ✅ versão fixa (gerenciada pelo BOM ou declarada) -->
<version>2.17.1</version>
```

## 3.8 Exemplo prático: achar e corrigir

Cenário didático: o `pom.xml` declara uma versão antiga do Log4j.

```xml
<!-- ❌ -->
<dependency>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-core</artifactId>
  <version>2.14.1</version>   <!-- vulnerável ao Log4Shell (CVE-2021-44228) -->
</dependency>
```

Passos:

```text
1. DETECTAR   mvn dependency-check:check  (ou alerta do Dependabot)  → CVE-2021-44228, CVSS 10
2. AVALIAR    exposta à Internet? usa log4j-core? há exploração pública? → sim → urgência máxima
3. CORRIGIR   subir para uma versão corrigida (ou remover a dependência)
4. VERIFICAR  mvn dependency:tree  → a versão antiga não aparece mais (inclusive transitiva)
5. RETESTAR   mvn dependency-check:check passa; testes automatizados passam
6. PREVENIR   Dependabot + SCA no pipeline com falha acima de CVSS 7
```

### Demonstração: bibliotecas antigas no laboratório Java

No [laboratório do módulo](07-laboratorio-java-configuracao-seguranca.md) o `pom.xml` fixa, **de propósito**, duas versões antigas. Elas existem de verdade e têm CVE publicada:

| Biblioteca | Versão no laboratório | CVE | CVSS | Corrigida em |
|---|---|---|---|---|
| Apache Commons Text | 1.9 | CVE-2022-42889 (*Text4Shell*) | 9.8 | 1.10.0 |
| SnakeYAML | 1.33 | CVE-2022-1471 | 9.8 | 2.0 |

**Text4Shell** acontece quando texto do usuário passa por um interpolador que executa *lookups* (`url`, `file`, `sys`...):

```mermaid
sequenceDiagram
    participant U as Usuário
    participant C as Controller
    participant L as commons-text 1.9
    participant F as Arquivo local
    U->>C: GET template com texto contendo um lookup url
    C->>L: createInterpolator.replace texto
    L->>L: Interpreta o lookup como expressão
    L->>F: Lê o arquivo indicado
    F-->>L: Conteúdo do arquivo
    L-->>C: Texto já com o conteúdo
    C-->>U: Resposta contendo o segredo
```

> No laboratório o alvo é um arquivo temporário com um segredo **fictício**, criado pela própria aplicação. Nada da sua máquina é lido. O *lookup* `script` não é usado porque o motor JavaScript (Nashorn) foi removido do Java 15 em diante; em Java antigo ele era o caminho para executar código.

O mesmo laboratório roda de dois jeitos, e a comparação é a lição:

```bash
mvn spring-boot:run                 # commons-text 1.9 e snakeyaml 1.33
mvn spring-boot:run -Patualizado    # commons-text 1.12.0 e snakeyaml 2.3
```

| Caso | Biblioteca antiga | Biblioteca atualizada | Código seguro |
|---|---|---|---|
| Lookup `url` lê arquivo local | ❌ falha | ✅ não reproduz | ✅ protegido |
| Lookup `file` lê arquivo local | ❌ falha | ❌ **continua falhando** | ✅ protegido |
| Lookup `sys` revela dados do servidor | ❌ falha | ❌ **continua falhando** | ✅ protegido |
| YAML cria `java.io.File` por tag global | ❌ falha | ✅ tag recusada | ✅ protegido |

Duas conclusões para levar:

1. **Atualizar a biblioteca corrige a CVE, mas nem sempre o risco todo.** O `file` e o `sys` seguem resolvendo na versão corrigida, porque são recursos da biblioteca, não bugs.
2. **O código seguro protege mesmo com a biblioteca antiga.** Substituir só variáveis de um mapa fechado (`new StringSubstitutor(mapa)`) e carregar YAML com `SafeConstructor` eliminam o problema na origem: **nunca trate entrada do usuário como código ou como modelo**.

```mermaid
flowchart TD
    E["Entrada do usuário"] --> A{"Camada 1<br/>Código seguro?<br/>mapa fechado, SafeConstructor"}
    A -- Sim --> OK["Protegido, mesmo com<br/>a biblioteca antiga"]
    A -- Não --> B{"Camada 2<br/>Biblioteca atualizada?"}
    B -- Sim --> P["Parcialmente protegido<br/>file e sys ainda resolvem"]
    B -- Não --> F["Explorável<br/>Text4Shell e YAML"]
    style OK fill:#dcfce7,stroke:#22c55e,color:#000
    style P fill:#fef3c7,stroke:#f59e0b,color:#000
    style F fill:#fee2e2,stroke:#ef4444,color:#000
```

O painel do laboratório também mostra um **"SCA de bolso"**: a versão **realmente carregada** de cada biblioteca, comparada a um pequeno catálogo de CVEs. É o que o OWASP Dependency-Check e o Dependabot fazem, em escala reduzida.

## 3.9 Checklist rápido

- [ ] Sei **o que** minha aplicação usa (direto e transitivo)? Existe **SBOM**?
- [ ] Há **SCA** no pipeline (Dependency-Check, Dependabot, Snyk, Trivy)?
- [ ] Priorizo por **severidade, exploração, exposição e uso real**?
- [ ] Nenhuma versão **sem suporte** em produção?
- [ ] Versões **fixas** e repositórios confiáveis, com HTTPS?
- [ ] Atualizo **com frequência**, com testes automatizados?
- [ ] Existe um **processo de emergência** para falhas críticas?

## 3.10 Resumo

- A maior parte do código da aplicação é **de terceiros** e roda com as **suas** permissões.
- Falhas podem estar em dependências **transitivas**: enxergue a árvore completa e mantenha um **SBOM**.
- **CVE** identifica a falha; **CVSS** mede a gravidade; priorize também por **exploração, exposição e uso real**.
- **Atualize** com frequência; versões **sem suporte** não recebem correção.
- Proteja a **cadeia de suprimentos**: versões fixas, origem confiável, checksums/assinaturas, atenção a nomes parecidos.
- Automatize: **SCA no pipeline** e atualização automática de dependências.

**Próximo:** [4. Logs e monitoramento](04-logs-e-monitoramento.md)
