# Módulo 6 — Configuração, Criptografia, Dependências e Monitoramento

**Carga horária:** 1 hora
**Pré-requisito:** Módulos 1 a 5 (HTTP, SQL Injection, XSS, controle de acesso, testes e desenvolvimento seguro)

> **Aviso:** os exemplos "ruins" existem apenas para mostrar o que **não** fazer. Pratique somente no laboratório do curso ou em ambientes próprios.

---

## O que você vai aprender

Código correto não basta: uma aplicação segura também depende do **ambiente ao redor do código**. Ao final deste módulo você será capaz de:

- diferenciar a configuração de **desenvolvimento** da de **produção** e desligar o que não deve existir em produção (debug, console do banco, erros detalhados);
- manter **segredos fora do código-fonte** e agir quando um segredo vaza;
- aplicar o **menor privilégio** a contas e serviços e configurar **cabeçalhos** e **cookies** de segurança;
- escolher a proteção certa para os dados: **hash**, **criptografia**, **HTTPS/TLS**, e decidir o que guardar, por quanto tempo e quem acessa;
- avaliar o risco das **dependências de terceiros** (diretas e transitivas) e priorizar atualizações;
- registrar os **eventos de segurança** certos, sem expor dados sensíveis, e entender como **logs, alertas e resposta a incidentes** se conectam.

## Como estudar

```text
CONCEITO → EXEMPLO → DEMONSTRAÇÃO → ANÁLISE → CORREÇÃO → RETESTE → LABORATÓRIO
```

Aqui o "reteste" muda de forma: você **revisa configurações e dependências** e **verifica nos logs** se o evento apareceu.

## Roteiro (1 hora + laboratório Java opcional)

| # | Arquivo | Conteúdo | Tempo |
|---|---|---|---:|
| 1 | [01-configuracao-segura.md](01-configuracao-segura.md) | Dev x produção, debug, segredos, menor privilégio, headers e cookies | 12 min |
| 2 | [02-protecao-de-dados-e-criptografia.md](02-protecao-de-dados-e-criptografia.md) | Hash x criptografia, TLS, dados armazenados, permissões e retenção | 13 min |
| 3 | [03-dependencias-de-terceiros.md](03-dependencias-de-terceiros.md) | Inventário, CVEs, atualização, origem e integridade de pacotes | 10 min |
| 4 | [04-logs-e-monitoramento.md](04-logs-e-monitoramento.md) | O que registrar, o que nunca registrar, detecção, alertas, incidentes | 10 min |
| 5 | [05-laboratorio-e-exercicios.md](05-laboratorio-e-exercicios.md) | Atividade prática (4 achados), exercícios e gabarito | 10 min |
| 6 | [06-resumo-e-glossario.md](06-resumo-e-glossario.md) | Resumo, checklist, glossário, referências | 5 min |
| 7 | [07-laboratorio-java-configuracao-seguranca.md](07-laboratorio-java-configuracao-seguranca.md) | **Laboratório Java (extra):** bibliotecas antigas, criptografia, configuração e logs, em versão vulnerável x segura | +20 min |

## Mapa do módulo

```mermaid
flowchart TD
    A["Código seguro<br/>módulos 2 a 5"] --> B["Configuração<br/>dev ≠ prod, segredos"]
    A --> C["Dados<br/>hash, criptografia, TLS, retenção"]
    A --> D["Dependências<br/>inventário, CVEs, atualização"]
    A --> E["Logs<br/>o que registrar, alertas"]
    B --> F["Preparar → Detectar → Responder"]
    C --> F
    D --> F
    E --> F
    style A fill:#e0f2fe,stroke:#0284c7,color:#000
    style F fill:#dcfce7,stroke:#16a34a,color:#000
```

## A ideia que conecta tudo

```text
Uma aplicação segura no código pode ser insegura na configuração,
nos dados que guarda, nas bibliotecas que usa ou na falta de visibilidade.
```

| Pergunta | Tópico |
|---|---|
| "O que está ligado em produção que não deveria?" | 1 Configuração |
| "Onde estão as senhas e chaves do sistema?" | 1 Configuração |
| "Se o banco vazar, o que o atacante consegue ler?" | 2 Dados e criptografia |
| "Alguma biblioteca que usamos tem falha conhecida?" | 3 Dependências |
| "Se alguém atacar agora, nós percebemos?" | 4 Logs e monitoramento |

## Conexão com os laboratórios anteriores

Os laboratórios dos módulos 2 a 5 trazem, **de propósito**, configurações que seriam falhas em produção: console do H2 aberto, senhas fixas no código e em `data.sql`, `Server: Apache/2.4.29` simulado, erros com pilha, SQL no log em modo `DEBUG`. Neste módulo você aprende a **reconhecer e corrigir** cada um deles.

## Laboratório Java

A pasta [`laboratorio-configuracao-seguranca/`](laboratorio-configuracao-seguranca/) traz um projeto Spring Boot (Java 25) com **bibliotecas antigas de propósito** (Commons Text 1.9 e SnakeYAML 1.33) para você **ver** uma dependência vulnerável sendo explorada e depois corrigida. Veja o roteiro em [07-laboratorio-java-configuracao-seguranca.md](07-laboratorio-java-configuracao-seguranca.md).

```bash
cd laboratorio-configuracao-seguranca
mvn spring-boot:run                 # bibliotecas antigas (vulneráveis)
mvn spring-boot:run -Patualizado    # bibliotecas corrigidas
# abra http://localhost:8080
```
