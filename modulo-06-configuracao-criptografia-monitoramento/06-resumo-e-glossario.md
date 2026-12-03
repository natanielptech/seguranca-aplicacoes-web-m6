# 6. Resumo, checklist e glossário

## 6.1 O módulo em uma página

```text
CONFIGURAÇÃO
  Dev ≠ produção: sem debug, sem console do banco, sem erros detalhados, sem Swagger/Actuator abertos
  Segredos FORA do código (variáveis/cofre); vazou → REVOGAR (apagar o commit não basta)
  Menor privilégio: banco, SO, nuvem, pessoas
  Cabeçalhos e cookies de segurança, conferidos em produção

DADOS E CRIPTOGRAFIA
  Classificar, minimizar, limitar finalidade e retenção
  Senha → hash com salt · integridade → hash/HMAC · dado a recuperar → AES-GCM
  Base64 NÃO é proteção · não inventar algoritmo
  TLS 1.2/1.3 em tudo + HSTS · a CHAVE é o ponto crítico (cofre, rotação)

DEPENDÊNCIAS
  Diretas e transitivas · SBOM · SCA no pipeline
  CVE identifica · CVSS mede · priorizar por exploração, exposição e uso real
  Atualizar com frequência · cadeia de suprimentos: versões fixas, origem, checksums

LOGS E MONITORAMENTO
  Registrar autenticação, autorização e ações sensíveis (quando, quem, de onde, o quê, resultado)
  NUNCA senhas, tokens, cartões, dados pessoais completos · neutralizar entradas
  Centralizar, proteger, definir retenção · alertas poucos e acionáveis
  Resposta a incidentes: preparar → detectar → conter → erradicar → recuperar → aprender
```

Visão geral do módulo:

```mermaid
mindmap
  root((Módulo 6))
    Configuração
      Dev diferente de produção
      Segredos fora do código
      Menor privilégio
      Cabeçalhos e cookies
    Dados
      Hash para senha
      AES-GCM para dados
      TLS em trânsito
      Chaves no KMS
    Dependências
      Inventário e SBOM
      CVE, CVSS, EPSS
      Atualizar em passos pequenos
      Código seguro como segunda camada
    Logs
      Registrar o certo
      Nunca senha ou token
      Injeção de linha
      Alertas e incidentes
```

## 6.2 Conexão com os módulos anteriores

| Falha / controle | Módulo | Defesa neste módulo |
|---|---|---|
| Console do H2 aberto, erros com pilha | 2 a 5 (labs) | Perfil de produção (tópico 1) |
| Senhas de teste no código e em `data.sql` | 2 a 5 (labs) | Segredos fora do código (tópico 1) |
| SQL Injection com conta administradora | 2 | Menor privilégio no banco (tópico 1) |
| Cookies e cabeçalhos sem proteção | 4 | Cabeçalhos e cookies em produção (tópico 1) |
| Senha em texto puro | 5 | Hash vs criptografia (tópico 2) |
| Tráfego visível no proxy | 4 | TLS e HSTS (tópico 2) |
| Segredo de MFA em texto na tabela | 5 | Criptografia em repouso (tópico 2) |
| Bibliotecas do laboratório | 2 a 5 | SCA e atualização (tópico 3) |
| Rate limiting, 403, BOLA sem registro | 5 | Logs e alertas (tópico 4) |

## 6.3 Checklist do desenvolvedor e da equipe

### Configuração

- [ ] Perfil de produção separado, escolhido **fora** do código?
- [ ] Debug, console do banco, Swagger e Actuator fechados?
- [ ] Erros genéricos, com detalhe só no log?
- [ ] **Nenhum segredo** no repositório (nem no histórico)? Rotação definida?
- [ ] Banco, SO e nuvem com **menor privilégio**; aplicação fora do `root`?
- [ ] HTTPS, cabeçalhos e cookies de segurança **conferidos**?

### Dados

- [ ] Dados **classificados**; coletamos só o necessário?
- [ ] Senhas com **hash** (Argon2id/BCrypt); campos sensíveis com **AES-GCM**?
- [ ] **TLS 1.2/1.3**, HSTS, validação de certificado ligada?
- [ ] Chaves em **cofre**, com rotação e separação por finalidade?
- [ ] **Retenção** definida; produção **não** copiada para teste?
- [ ] Backups cifrados e **restauração testada**?

### Dependências

- [ ] Inventário (e **SBOM**) atualizado?
- [ ] **SCA** no pipeline, com falha acima do limite definido?
- [ ] Nenhum componente **sem suporte** em produção?
- [ ] Versões **fixas** e fontes confiáveis?
- [ ] Processo de **emergência** para falha crítica?

### Logs e monitoramento

- [ ] Eventos de **autenticação e autorização** registrados, com correlação?
- [ ] **Sem** dados sensíveis nos logs? Entradas neutralizadas?
- [ ] Logs **centralizados, protegidos** e com retenção?
- [ ] Alertas **acionáveis**, com dono e procedimento?
- [ ] **Plano de resposta a incidentes** testado?

## 6.4 Glossário

| Termo | Significado |
|---|---|
| **Security Misconfiguration** | Falha causada por configuração insegura (debug ligado, painel aberto, senha padrão) |
| **Perfil (Spring profile)** | Conjunto de configurações por ambiente (`dev`, `prod`) |
| **Segredo** | Credencial que dá acesso (senha, token, chave de API, chave de criptografia) |
| **Cofre de segredos** | Serviço que guarda e entrega segredos com controle de acesso e rotação (Vault, Secrets Manager) |
| **Rotação** | Troca periódica ou por incidente de um segredo/chave |
| **Menor privilégio** | Conceder só o acesso necessário e pelo tempo necessário |
| **HSTS** | Cabeçalho que obriga o navegador a usar HTTPS |
| **TLS** | Protocolo que cifra e autentica a comunicação (base do HTTPS) |
| **Hash** | Função de uma via que gera uma impressão de tamanho fixo |
| **HMAC** | Hash com chave secreta, para autenticar mensagens |
| **AES-GCM** | Criptografia simétrica **autenticada** (sigilo + integridade) |
| **IV / nonce** | Valor único por cifragem, guardado junto do dado |
| **Criptografia em repouso** | Cifrar dados armazenados (disco, banco, backup) |
| **KMS / HSM** | Serviço/hardware de gestão e proteção de chaves |
| **Minimização** | Coletar e guardar apenas o necessário |
| **LGPD** | Lei Geral de Proteção de Dados (Lei 13.709/2018) |
| **Dependência transitiva** | Dependência de uma dependência |
| **SBOM** | Lista de componentes de software (CycloneDX, SPDX) |
| **SCA** | Análise de composição de software: cruza dependências com falhas conhecidas |
| **CVE** | Identificador público de uma vulnerabilidade |
| **CVSS** | Nota de gravidade de 0 a 10 |
| **EPSS / CISA KEV** | Probabilidade de exploração / catálogo de falhas exploradas ativamente |
| **End-of-life (EOL)** | Versão que não recebe mais correções |
| **Typosquatting** | Pacote malicioso com nome parecido com o de um pacote legítimo |
| **Cadeia de suprimentos** | Tudo que entra no software: bibliotecas, ferramentas de build, imagens, pipeline |
| **Log injection** | Forjar entradas de log com quebras de linha no dado do usuário |
| **Log estruturado** | Log em formato de campos (JSON), fácil de buscar e alertar |
| **MDC** | Contexto por requisição nos logs (por exemplo, `requestId`) |
| **SIEM** | Plataforma que centraliza e correlaciona logs e gera alertas |
| **Alert fatigue** | Alertas demais, que acabam ignorados |
| **Incidente** | Evento que compromete confidencialidade, integridade ou disponibilidade |
| **Pós-incidente** | Análise sem culpados, para aprender e melhorar |

## 6.5 Perguntas frequentes

**"Variável de ambiente é seguro o bastante para segredos?"**
É muito melhor do que o código, e suficiente para muitos casos. Para rotação, auditoria e controle fino, use um **cofre**. Em qualquer caso, evite imprimir variáveis em logs e telas de diagnóstico.

**"Posso deixar o Actuator aberto na rede interna?"**
Rede interna não é barreira: um atacante que entre em qualquer máquina chega lá. Exponha só `health` e proteja o resto com autenticação.

**"Preciso criptografar o banco inteiro e também os campos?"**
São camadas diferentes. A cifra de disco/banco protege contra perda de mídia e backup; a cifra de **campo** protege dados muito sensíveis até de quem consegue ler o banco.

**"Atualizar tudo sempre não quebra a aplicação?"**
Pode, por isso: atualize **com frequência e em passos pequenos**, com **testes automatizados**. Acumular atualizações é o que torna a migração perigosa.

**"Quanto tempo guardar os logs?"**
Depende do risco, da regulação e da LGPD. Tempo suficiente para investigar (muitos ataques são descobertos meses depois) e **não mais** que o necessário.

**"WAF resolve o problema das bibliotecas vulneráveis?"**
Ajuda como **mitigação temporária**, mas não substitui a atualização.

## 6.6 Referências para aprofundar

- OWASP Top 10: <https://owasp.org/www-project-top-ten/> (Security Misconfiguration, Vulnerable and Outdated Components, Logging and Monitoring Failures)
- OWASP Cheat Sheet Series: <https://cheatsheetseries.owasp.org/>
  - Secrets Management, Logging, Cryptographic Storage, Transport Layer Security, Vulnerable Dependency Management, Docker/Kubernetes Security
- OWASP Dependency-Check: <https://owasp.org/www-project-dependency-check/>
- CycloneDX (SBOM): <https://cyclonedx.org/>
- NVD: <https://nvd.nist.gov/> · CISA KEV: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- Spring Boot, *Production-ready Features* (Actuator) e *Externalized Configuration*: <https://docs.spring.io/spring-boot/>
- Google Tink: <https://developers.google.com/tink>
- SSL Labs: <https://www.ssllabs.com/ssltest/>
- NIST SP 800-61 (resposta a incidentes): <https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final>
- ANPD (LGPD): <https://www.gov.br/anpd/>

## 6.7 Próximo módulo

**Módulo 7: Auditoria de Segurança e Projeto Final.**

Você aprendeu a **encontrar** (módulos 2 a 4), a **corrigir** (módulo 5) e a cuidar do **ambiente ao redor do código** (módulo 6). No módulo 7 você junta tudo em uma **auditoria completa**: mapear a aplicação, testar, classificar o risco, corrigir e retestar.
