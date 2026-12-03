package br.com.curso.configseg;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.commons.text.StringSubstitutor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.yaml.snakeyaml.Yaml;

import br.com.curso.configseg.Models.CifrarRequest;
import br.com.curso.configseg.Models.DecifrarRequest;
import br.com.curso.configseg.Models.LoginRequest;

/**
 * VERSÃO VULNERÁVEL: cada método reproduz um erro real de configuração, criptografia,
 * dependência ou log. NUNCA copie este código para um sistema de verdade.
 */
@RestController
@RequestMapping("/vulneravel")
public class VulnerableController {

    private static final Logger LOG = LoggerFactory.getLogger(VulnerableController.class);

    private final CryptoService cripto;
    private final AuditLog auditLog;
    private final String dbUrl;
    private final String dbSenha;
    private final String apiKey;

    public VulnerableController(CryptoService cripto, AuditLog auditLog,
                                @Value("${app.demo.db-url}") String dbUrl,
                                @Value("${app.demo.db-password}") String dbSenha,
                                @Value("${app.demo.api-key}") String apiKey) {
        this.cripto = cripto;
        this.auditLog = auditLog;
        this.dbUrl = dbUrl;
        this.dbSenha = dbSenha;
        this.apiKey = apiKey;
    }

    // ============================================================ 1. CONFIGURAÇÃO
    /** ERRO: endpoint de diagnóstico exposto, igual a um /actuator/env aberto. */
    @GetMapping("/actuator/env")
    public Map<String, Object> actuatorEnv() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("app.demo.db-url", dbUrl);
        m.put("app.demo.db-password", dbSenha);
        m.put("app.demo.api-key", apiKey);
        m.put("java.version", System.getProperty("java.version"));
        m.put("os.name", System.getProperty("os.name"));
        return m;
    }

    @GetMapping("/saude")
    public Map<String, String> saude() {
        return Map.of("status", "UP");
    }

    /** ERRO: a exceção sobe até o cliente com mensagem, classe e pilha. */
    @GetMapping("/erro")
    public Map<String, Object> erro() {
        throw new IllegalStateException(
                "Falha ao conectar em " + dbUrl + " com usuário loja_app e senha " + dbSenha);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> vazaTudo(Exception e, HttpServletRequest req) {
        List<String> pilha = Arrays.stream(e.getStackTrace()).limit(5).map(StackTraceElement::toString).toList();
        Map<String, Object> corpo = new LinkedHashMap<>();
        corpo.put("erro", e.getMessage());
        corpo.put("tipo", e.getClass().getName());
        corpo.put("caminho", req.getRequestURI());
        corpo.put("stacktrace", pilha);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(corpo);
    }

    // ============================================================ 2. CRIPTOGRAFIA
    @PostMapping("/cripto/cifrar")
    public Map<String, Object> cifrar(@RequestBody CifrarRequest req) throws GeneralSecurityException {
        byte[] ct = cripto.ecbCifrar(req.texto());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("algoritmo", "AES/ECB/PKCS5Padding, chave fixa no código");
        m.put("dados", Base64.getEncoder().encodeToString(ct));
        m.put("blocos", CryptoService.blocos(ct, 0, ct.length));
        return m;
    }

    /** ERRO: sem autenticação, blocos trocados ou repetidos são aceitos em silêncio. */
    @PostMapping("/cripto/decifrar")
    public Map<String, String> decifrar(@RequestBody DecifrarRequest req) throws GeneralSecurityException {
        return Map.of("texto", cripto.ecbDecifrar(Base64.getDecoder().decode(req.dados())));
    }

    // ============================================================ 3. DEPENDÊNCIAS
    /**
     * ERRO: texto do usuário passa por um interpolador que executa lookups.
     * Com commons-text 1.9 isso é a CVE-2022-42889 (Text4Shell).
     */
    @GetMapping("/dependencias/template")
    public Map<String, String> template(@RequestParam String texto) {
        String saida;
        try {
            saida = StringSubstitutor.createInterpolator().replace(texto);
        } catch (IllegalArgumentException e) {
            saida = "ERRO: " + e.getMessage();
        }
        return Map.of("entrada", texto, "saida", saida);
    }

    /** ERRO: Yaml.load() em dado não confiável (CVE-2022-1471 até a 1.33). */
    @PostMapping("/dependencias/yaml")
    public ResponseEntity<Map<String, String>> yaml(@RequestBody String corpo) {
        try {
            Object obj = new Yaml().load(corpo);
            return ResponseEntity.ok(Map.of(
                    "tipo", obj == null ? "null" : obj.getClass().getName(),
                    "valor", String.valueOf(obj)));
        } catch (RuntimeException e) {
            String motivo = e.getMessage() == null ? e.getClass().getSimpleName()
                    : e.getMessage().lines().findFirst().orElse("");
            return ResponseEntity.badRequest().body(Map.of("erro", motivo));
        }
    }

    // ============================================================ 4. LOGS
    /** ERRO: concatena entrada crua (injeção de linha) e grava a senha no log. */
    @PostMapping("/logs/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody LoginRequest req) {
        String linha = "INFO login falhou usuario=" + req.usuario() + " senha=" + req.senha();
        LOG.info("{}", "login falhou (detalhes no arquivo de auditoria)");
        auditLog.add(linha);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("mensagem", "credenciais inválidas"));
    }
}
