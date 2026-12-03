# 2. Proteção de dados e criptografia

> No módulo 5 você viu o **hash de senhas**. Aqui está o quadro completo: que técnica usar para cada tipo de dado, em trânsito e armazenado, e como decidir **o que guardar**.

## 2.1 Primeiro: que dados temos?

Antes de proteger, **classifique**:

| Categoria | Exemplos | Cuidado |
|---|---|---|
| **Público** | Catálogo de produtos | Integridade |
| **Interno** | Relatórios internos | Acesso restrito |
| **Pessoal** | Nome, e-mail, CPF, endereço, telefone | **LGPD**: finalidade, minimização, direitos do titular |
| **Pessoal sensível** | Saúde, biometria, religião, orientação sexual | Proteção reforçada e base legal específica |
| **Credenciais e segredos** | Senhas, tokens, chaves | Nunca em texto puro; nunca em log |
| **Financeiro** | Cartão, conta | Normas do setor (por exemplo, PCI DSS): **não guarde o CVV** |

```text
Dado que você não coleta é um dado que você não precisa proteger (nem pode vazar).
```

Princípios:

- **Minimização:** colete e guarde só o necessário.
- **Finalidade:** use só para o fim informado.
- **Retenção limitada:** apague quando não for mais necessário.

## 2.2 Hash x criptografia (e o que mais existe)

| Técnica | Reversível? | Chave? | Para quê |
|---|---|---|---|
| **Hash** (SHA-256) | ❌ Não | ❌ | Verificar **integridade** (arquivos, downloads) |
| **Hash de senha** (Argon2id, BCrypt) | ❌ Não | ❌ (tem salt) | **Senhas**: só precisam ser **conferidas** |
| **HMAC** | ❌ Não | ✅ (segredo) | Autenticar mensagens/tokens (assinatura simétrica) |
| **Criptografia simétrica** (AES-GCM) | ✅ Sim | ✅ (mesma chave) | Dados que **precisam ser lidos de novo** (documento, CPF, segredo de MFA) |
| **Criptografia assimétrica** (RSA, ECDSA) | ✅ Sim | ✅ (par de chaves) | Troca de chaves, **assinatura digital**, certificados (TLS) |

Como escolher:

```text
Precisa LER o dado de novo?
   ├─ Não, só CONFERIR (senha)       → HASH com salt (Argon2id/BCrypt)
   ├─ Não, só verificar integridade  → HASH (SHA-256) ou HMAC
   └─ Sim, precisa recuperar         → CRIPTOGRAFIA (AES-256-GCM) com chave bem guardada
```

```mermaid
flowchart TD
    Q{"Precisa ler o dado<br/>de novo?"}
    Q -- "Não, só conferir<br/>a senha" --> H["Hash de senha com salt<br/>Argon2id ou BCrypt"]
    Q -- "Não, só verificar<br/>integridade" --> S["SHA-256 ou HMAC"]
    Q -- "Sim, precisa<br/>recuperar" --> E["Criptografia<br/>AES-256-GCM"]
    E --> K["Chave guardada à parte<br/>KMS ou Vault"]
```

Erros clássicos:

| Erro | Por que é ruim |
|---|---|
| "Criptografar" senha | Quem tem a chave lê **todas** as senhas |
| Base64 como "proteção" | Base64 é **codificação**, qualquer um decodifica |
| MD5/SHA-1 para senha ou assinatura | Rápidos e quebrados para esses usos |
| Inventar o próprio algoritmo | Quase sempre tem falha. Use primitivas padrão |
| Chave no código ou ao lado do dado | Anula a proteção |
| Modo ECB / IV repetido | Padrões vazam; GCM com IV repetido é desastroso |

## 2.3 Dados em trânsito: HTTPS/TLS

**TLS** cifra e autentica a comunicação entre cliente e servidor. Sem ele, quem está no caminho (Wi-Fi público, provedor, proxy) **lê e altera** senhas, cookies e dados (você viu isso no proxy do módulo 4).

| Boa prática | Detalhe |
|---|---|
| **HTTPS em tudo** | Inclusive APIs e comunicação **entre serviços** |
| **Versões modernas** | TLS 1.2 no mínimo; TLS 1.3 preferível. Desabilitar SSL e TLS 1.0/1.1 |
| **HSTS** | `Strict-Transport-Security` obriga o navegador a usar HTTPS |
| **Redirecionar** HTTP → HTTPS | E marcar cookies como `Secure` |
| **Certificado válido** | Cadeia confiável, renovação automática (por exemplo, Let's Encrypt) |
| **Nunca** desativar a validação | `trustAllCerts` e `verify=false` "para funcionar" anulam o TLS |
| **Cifras fortes** | Use a configuração recomendada do servidor/provedor |

```properties
# Spring Boot com TLS próprio (em geral, o TLS termina no proxy/balanceador)
server.ssl.enabled=true
server.ssl.key-store=${SSL_KEYSTORE_PATH}
server.ssl.key-store-password=${SSL_KEYSTORE_PASSWORD}
server.ssl.enabled-protocols=TLSv1.3,TLSv1.2
```

> Verifique com ferramentas como **SSL Labs** (<https://www.ssllabs.com/ssltest/>) ou `testssl.sh`.

Visão simplificada do que acontece quando o navegador abre uma página HTTPS:

```mermaid
sequenceDiagram
    participant N as Navegador
    participant S as Servidor
    N->>S: ClientHello, versões e cifras aceitas
    S-->>N: Certificado e parâmetros de chave
    N->>N: Valida o certificado, cadeia, domínio e validade
    N->>S: Parâmetros de chave do cliente
    Note over N,S: As duas pontas derivam a mesma chave de sessão
    N->>S: Dados cifrados com a chave de sessão
    S-->>N: Dados cifrados com a chave de sessão
```

## 2.4 Dados armazenados

| Camada | Proteção |
|---|---|
| **Disco / banco / backups** | Criptografia em repouso (do provedor, do banco ou do volume). Protege contra perda de disco e backup, **não** contra SQL Injection (o banco decifra para a aplicação) |
| **Campos sensíveis** | Criptografia **na aplicação** (AES-GCM) para CPF, documentos, segredo de MFA; protege até de quem lê o banco |
| **Senhas** | Hash com salt (módulo 5) |
| **Cartões** | Tokenização por provedor de pagamento; não armazene o número completo |
| **Backups** | Criptografados, com acesso restrito e **teste de restauração** |
| **Mascaramento** | Exibir `***.***.***-12` em tela e em relatórios |

### Exemplo: AES-256-GCM em Java

```java
SecretKey chave = obterChaveDoGerenciadorDeSegredos();   // 256 bits, NUNCA no código

byte[] iv = new byte[12];                                 // IV de 96 bits, ÚNICO a cada cifragem
new SecureRandom().nextBytes(iv);

Cipher cifra = Cipher.getInstance("AES/GCM/NoPadding");
cifra.init(Cipher.ENCRYPT_MODE, chave, new GCMParameterSpec(128, iv));
byte[] cifrado = cifra.doFinal(texto.getBytes(StandardCharsets.UTF_8));

// guardar: iv + cifrado (o IV não é segredo)
byte[] armazenar = ByteBuffer.allocate(iv.length + cifrado.length).put(iv).put(cifrado).array();
```

Pontos importantes:

- **GCM** é *autenticado*: se alguém alterar o dado cifrado, a decifragem **falha** (integridade + sigilo).
- O **IV** deve ser **diferente a cada cifragem** com a mesma chave; guarde-o junto do dado.
- A **chave** vem de um cofre (KMS/Vault) e é **rotacionada**; sem ela, o dado é inútil, por isso o cofre é crítico.
- Em produção, prefira uma biblioteca de alto nível (por exemplo, **Google Tink**, **Spring Security Crypto** `Encryptors`) que já evita esses erros.

O que o **GCM** oferece além do sigilo é a **integridade**: se alguém alterar o dado cifrado, a operação **falha**. No modo ECB, a alteração passa despercebida (você verá isso no laboratório Java):

```mermaid
sequenceDiagram
    participant A as Aplicação
    participant D as Banco ou arquivo
    participant X as Atacante
    A->>D: Grava IV, texto cifrado e tag, com AES-GCM
    X->>D: Altera 1 bit do texto cifrado
    A->>D: Lê o registro
    A->>A: Confere a tag de autenticação
    Note over A: A tag não confere, a operação falha e gera alerta
    Note over A,D: Em AES-ECB a alteração passaria em silêncio
```

## 2.5 Gestão de chaves

A criptografia só é tão forte quanto o **segredo da chave**.

| Prática | Por quê |
|---|---|
| Chaves em **KMS/HSM/Vault**, não no código nem no banco | Separar chave e dado |
| **Rotação** periódica e por incidente | Limitar o dano de um vazamento |
| **Chaves diferentes** por finalidade/ambiente | Um vazamento não abre tudo |
| **Backup** seguro das chaves | Perder a chave = perder os dados |
| **Auditoria** de uso da chave | Detectar abuso |

Um desenho muito usado para organizar as chaves é a **criptografia em envelope**: uma chave-mestra (KEK) fica no KMS e protege as chaves de dados (DEK), que por sua vez cifram os dados. Girar a KEK recifra apenas as DEKs, não todo o banco.

```mermaid
flowchart LR
    KMS["KMS ou HSM<br/>chave-mestra KEK"] -- "cifra e decifra" --> DEK["Chave de dados DEK<br/>guardada cifrada"]
    DEK -- "cifra" --> DADO["Dado do usuário"]
    DADO --> BD[("Banco<br/>dado cifrado + DEK cifrada")]
    DEK --> BD
```

## 2.6 Permissões e retenção

| Controle | Pergunta |
|---|---|
| **Quem** acessa? | Acesso por função, menor privilégio, registro de quem consultou dados sensíveis |
| **Quanto** vê? | Mascarar e limitar campos por perfil (BOPLA, módulo 5) |
| **Por quanto tempo** guarda? | Política de retenção com prazo; exclusão ou anonimização ao final |
| **Onde** circula? | Dados de produção **não** vão para ambientes de teste/desenvolvimento (use dados fictícios ou anonimizados) |
| **Quando** descarta? | Exclusão segura de backups, mídias e cópias |
| **Como** responde ao titular? | Processo para acesso, correção e exclusão (LGPD) |

Dados em **logs**, **e-mails**, **planilhas** e **cópias de banco** são os pontos esquecidos de vazamento.

## 2.7 Reteste: provar a proteção

| Verificação | Antes | Depois |
|---|---|---|
| `curl -I http://...` | Responde em HTTP | **Redireciona** para HTTPS e envia HSTS |
| Teste de TLS (SSL Labs) | TLS 1.0 aceito | Somente 1.2/1.3 |
| Olhar o banco (`SELECT cpf FROM ...`) | `123.456.789-09` legível | Conteúdo cifrado ilegível |
| Alterar um byte do dado cifrado | (sem proteção) | **Falha** na decifragem (GCM) |
| Procurar segredos/dados em logs | Aparecem | Ausentes ou mascarados |
| Restaurar um backup | Nunca testado | Testado e cifrado |

## 2.8 Resumo

- **Classifique** os dados; **minimize**, limite a **finalidade** e a **retenção**.
- Senha → **hash com salt**. Integridade → hash/HMAC. Dado a recuperar → **AES-GCM**.
- Base64 **não é** proteção; MD5/SHA-1 não servem para senha; não invente algoritmo.
- **TLS 1.2/1.3 em tudo**, com HSTS e validação de certificado **ligada**.
- A **chave** é o ponto crítico: cofre, rotação, separação por finalidade.
- Controle **quem acessa, quanto vê e por quanto tempo** o dado fica guardado.

**Próximo:** [3. Dependências de terceiros](03-dependencias-de-terceiros.md)
