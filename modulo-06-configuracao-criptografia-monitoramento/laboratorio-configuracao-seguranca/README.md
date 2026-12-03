# Laboratório do Módulo 6: configuração, criptografia, dependências antigas e logs

Aplicação **propositalmente vulnerável** (Spring Boot 4.2.0, Java 25) com duas versões lado a lado:

- `/vulneravel/**`: reproduz erros de configuração, criptografia, dependência e log;
- `/seguro/**`: os mesmos recursos com a correção aplicada.

As bibliotecas **Apache Commons Text 1.9** (CVE-2022-42889, *Text4Shell*) e **SnakeYAML 1.33** (CVE-2022-1471) são antigas **de propósito**. Rode somente na sua máquina e nunca exponha na Internet.

```bash
mvn spring-boot:run                 # bibliotecas antigas (vulneráveis)
mvn spring-boot:run -Patualizado    # commons-text 1.12.0 e snakeyaml 2.3
mvn test                            # 23 testes (também com -Patualizado)
```

Abra `http://localhost:8080`. O roteiro completo, com tarefas e gabarito, está em
[`../07-laboratorio-java-configuracao-seguranca.md`](../07-laboratorio-java-configuracao-seguranca.md).
