package br.com.curso.configseg;

import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.commons.text.StringSubstitutor;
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
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import br.com.curso.configseg.Models.CifrarRequest;
import br.com.curso.configseg.Models.DecifrarRequest;
import br.com.curso.configseg.Models.LoginRequest;

/** VERSÃO SEGURA: mesmos recursos, com a correção aplicada em cada ponto. */
@RestController
@RequestMapping("/seguro")
public class SecureController {

    private static final int LIMITE_FALHAS = 5;

    private final CryptoService cripto;
    private final AuditLog auditLog;
    private final String dbSenha;
    private final String apiKey;

    public SecureController(CryptoService cripto, AuditLog auditLog,
                            @Value("${app.demo.db-password}") String dbSenha,
                            @Value("${app.demo.api-key}") String apiKey) {
        this.cripto = cripto;
        this.auditLog = auditLog;
        this.dbSenha = dbSenha;
        this.apiKey = apiKey;
    }

    // ============================================================ 1. CONFIGURAÇÃO
    /** Endpoints de diagnóstico não existem para o público (em produção: rede interna + autenticação). */
    @GetMapping("/actuator/**")
    public ResponseEntity<Void> actuator() {
        return ResponseEntity.notFound().build();
    }

    /** Se for preciso mostrar configuração, mostre mascarada. */
    @GetMapping("/config")
    public Map<String, String> config() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("app.demo.db-password", TextoSeguro.mascarar(dbSenha));
        m.put("app.demo.api-key", TextoSeguro.mascarar(apiKey));
        m.put("origem", "variáveis de ambiente (nunca o repositório)");
        return m;
    }

    @GetMapping("/saude")
    public Map<String, String> saude() {
        return Map.of("status", "UP"); // sem versões, sem detalhes
    }

    @GetMapping("/erro")
    public Map<String, Object> erro() {
        throw new IllegalStateException("detalhe interno que nunca sai do servidor");
    }

    /** Resposta genérica para o cliente; o detalhe fica no log, ligado por um id de correlação. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> generico(Exception e, HttpServletRequest req) {
        String id = UUID.randomUUID().toString().substring(0, 8);
        auditLog.add("ERROR erro_interno id=" + id + " tipo=" + e.getClass().getSimpleName()
                + " caminho=" + TextoSeguro.paraLog(req.getRequestURI()));
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("erro", "Erro interno", "idCorrelacao", id));
    }

    // ============================================================ 2. CRIPTOGRAFIA
    @PostMapping("/cripto/cifrar")
    public ResponseEntity<Map<String, Object>> cifrar(@RequestBody CifrarRequest req) throws GeneralSecurityException {
        if (req.texto() == null || req.texto().length() > 1000) {
            return ResponseEntity.badRequest().build();
        }
        byte[] dados = cripto.gcmCifrar(req.texto());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("algoritmo", "AES-256-GCM, IV aleatório, chave fora do código");
        m.put("dados", Base64.getEncoder().encodeToString(dados));
        m.put("blocos", CryptoService.blocos(dados, 12, dados.length - 16)); // só o texto cifrado
        return ResponseEntity.ok(m);
    }

    /** Qualquer alteração (1 bit) invalida a tag de autenticação e a operação falha. */
    @PostMapping("/cripto/decifrar")
    public ResponseEntity<Map<String, String>> decifrar(@RequestBody DecifrarRequest req) {
        try {
            return ResponseEntity.ok(Map.of("texto", cripto.gcmDecifrar(Base64.getDecoder().decode(req.dados()))));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            auditLog.add("WARN cripto_falha motivo=dados_invalidos_ou_adulterados");
            return ResponseEntity.badRequest().body(Map.of("erro", "dados inválidos ou adulterados"));
        }
    }

    // ============================================================ 3. DEPENDÊNCIAS
    /**
     * Defesa em profundidade: o texto do usuário NUNCA vira um "template". Só
     * substituímos variáveis que NÓS definimos, em um mapa fechado. Isso protege
     * mesmo que a biblioteca esteja desatualizada.
     */
    @GetMapping("/dependencias/template")
    public Map<String, String> template(@RequestParam String texto) {
        StringSubstitutor fixo = new StringSubstitutor(Map.of("nome", "Aluno", "curso", "Segurança Web"));
        return Map.of("entrada", texto, "saida", fixo.replace(texto));
    }

    /** SafeConstructor só constrói tipos básicos (mapas, listas, textos, números). */
    @PostMapping("/dependencias/yaml")
    public ResponseEntity<Map<String, String>> yaml(@RequestBody String corpo) {
        if (corpo.length() > 10_000) {
            return ResponseEntity.badRequest().body(Map.of("erro", "YAML grande demais"));
        }
        try {
            Object obj = new Yaml(new SafeConstructor(new LoaderOptions())).load(corpo);
            return ResponseEntity.ok(Map.of(
                    "tipo", obj == null ? "null" : obj.getClass().getName(),
                    "valor", String.valueOf(obj)));
        } catch (RuntimeException e) {
            return ResponseEntity.badRequest().body(Map.of("erro", "YAML inválido ou com tipos não permitidos"));
        }
    }

    // ============================================================ 4. LOGS
    /** Log estruturado, sem a senha, com entrada neutralizada e alerta de força bruta. */
    @PostMapping("/logs/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody LoginRequest req, HttpServletRequest http) {
        String usuario = TextoSeguro.paraLog(req.usuario());
        String origem = http.getRemoteAddr();
        auditLog.add("INFO evento=login_falha usuario=" + usuario + " origem=" + origem);
        int falhas = auditLog.registrarFalha(usuario + "|" + origem);
        if (falhas >= LIMITE_FALHAS) {
            auditLog.add("ALERTA evento=possivel_forca_bruta usuario=" + usuario
                    + " origem=" + origem + " tentativas=" + falhas);
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("mensagem", "credenciais inválidas"));
    }
}
