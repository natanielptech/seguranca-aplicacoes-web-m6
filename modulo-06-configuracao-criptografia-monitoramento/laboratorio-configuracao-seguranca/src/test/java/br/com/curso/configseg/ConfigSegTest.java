package br.com.curso.configseg;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Os testes leem a versão REAL das bibliotecas carregadas e afirmam o comportamento
 * correto para ela. Rode com `mvn test` (bibliotecas antigas) e com
 * `mvn test -Patualizado` (bibliotecas corrigidas): os dois mundos passam.
 */
@SpringBootTest
@AutoConfigureMockMvc
class ConfigSegTest {

    @Autowired MockMvc mvc;
    @Autowired DependencyInspector inspector;
    @Autowired SegredoDemo segredo;
    @Autowired ObjectMapper json;

    @BeforeEach
    void limpa() throws Exception {
        mvc.perform(post("/api/lab/reset")).andExpect(status().isOk());
    }

    private boolean vulneravel(String artefato) {
        return inspector.inspecionar().stream()
                .filter(d -> d.artefato().equals(artefato)).findFirst().orElseThrow().vulneravel();
    }

    private JsonNode corpo(org.springframework.test.web.servlet.ResultActions r) throws Exception {
        return json.readTree(r.andReturn().getResponse().getContentAsString());
    }

    private List<String> linhasDoLog() throws Exception {
        JsonNode n = corpo(mvc.perform(get("/api/lab/logs")));
        return n.get("linhas").valueStream().map(JsonNode::asString).toList();
    }

    // ================================================================ 1. CONFIGURAÇÃO
    @Test
    void versaoVulneravelExpoeSegredosNoEndpointDeDiagnostico() throws Exception {
        mvc.perform(get("/vulneravel/actuator/env"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$['app.demo.db-password']").value("SENHA-FICTICIA-123"));
    }

    @Test
    void versaoSeguraNaoTemEndpointDeDiagnosticoENemMostraSegredoEmClaro() throws Exception {
        mvc.perform(get("/seguro/actuator/env")).andExpect(status().isNotFound());
        String texto = mvc.perform(get("/seguro/config")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(texto).doesNotContain("SENHA-FICTICIA-123").contains("****");
    }

    @Test
    void erroVulneravelVazaSenhaEPilhaEErroSeguroEGenerico() throws Exception {
        String ruim = mvc.perform(get("/vulneravel/erro")).andExpect(status().isInternalServerError())
                .andReturn().getResponse().getContentAsString();
        assertThat(ruim).contains("SENHA-FICTICIA-123").contains("stacktrace").contains("IllegalStateException");

        String bom = mvc.perform(get("/seguro/erro")).andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.idCorrelacao").exists())
                .andReturn().getResponse().getContentAsString();
        assertThat(bom).doesNotContain("detalhe interno").doesNotContain("stacktrace").doesNotContain("IllegalState");
        // o detalhe técnico existe, mas só no log, ligado pelo id
        assertThat(String.join("\n", linhasDoLog())).contains("erro_interno").contains("IllegalStateException");
    }

    @Test
    void cabecalhosVulneravelFalaDemaisESeguroEndurece() throws Exception {
        mvc.perform(get("/vulneravel/saude"))
                .andExpect(header().exists("X-Powered-By"))
                .andExpect(header().doesNotExist("X-Content-Type-Options"));
        mvc.perform(get("/seguro/saude"))
                .andExpect(header().doesNotExist("X-Powered-By"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().exists("Content-Security-Policy"));
    }

    // ================================================================ 2. CRIPTOGRAFIA
    private JsonNode cifrar(String versao, String texto) throws Exception {
        return corpo(mvc.perform(post("/" + versao + "/cripto/cifrar")
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(java.util.Map.of("texto", texto))))
                .andExpect(status().isOk()));
    }

    @Test
    void ecbRepeteBlocosIguaisEGcmNao() throws Exception {
        String repetido = "A".repeat(48); // 3 blocos iguais de 16 bytes
        JsonNode ecb = cifrar("vulneravel", repetido).get("blocos");
        assertThat(ecb.get(0).asString()).isEqualTo(ecb.get(1).asString()).isEqualTo(ecb.get(2).asString());

        JsonNode gcm = cifrar("seguro", repetido).get("blocos");
        assertThat(gcm.get(0).asString()).isNotEqualTo(gcm.get(1).asString());
        assertThat(gcm.get(1).asString()).isNotEqualTo(gcm.get(2).asString());
    }

    @Test
    void ecbEDeterministicoEGcmDevolveResultadoDiferenteACadaVez() throws Exception {
        assertThat(cifrar("vulneravel", "SALARIO=10000").get("dados").asString())
                .isEqualTo(cifrar("vulneravel", "SALARIO=10000").get("dados").asString());
        assertThat(cifrar("seguro", "SALARIO=10000").get("dados").asString())
                .isNotEqualTo(cifrar("seguro", "SALARIO=10000").get("dados").asString());
    }

    @Test
    void ecbAceitaBlocosTrocadosEmSilencioEGcmRejeitaAdulteracao() throws Exception {
        // ECB: trocar os dois primeiros blocos muda a mensagem e ninguém percebe
        String original = "AAAAAAAAAAAAAAAA" + "BBBBBBBBBBBBBBBB";
        byte[] ct = Base64.getDecoder().decode(cifrar("vulneravel", original).get("dados").asString());
        byte[] trocado = ct.clone();
        System.arraycopy(ct, 16, trocado, 0, 16);
        System.arraycopy(ct, 0, trocado, 16, 16);
        mvc.perform(post("/vulneravel/cripto/decifrar").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(java.util.Map.of("dados", Base64.getEncoder().encodeToString(trocado)))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.texto").value("BBBBBBBBBBBBBBBB" + "AAAAAAAAAAAAAAAA"));

        // GCM: inverter um único bit derruba a autenticação
        byte[] gcm = Base64.getDecoder().decode(cifrar("seguro", original).get("dados").asString());
        gcm[15] ^= 0x01;
        mvc.perform(post("/seguro/cripto/decifrar").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(java.util.Map.of("dados", Base64.getEncoder().encodeToString(gcm)))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.erro").value("dados inválidos ou adulterados"));
    }

    @Test
    void gcmDecifraOQueCifrouQuandoNadaFoiAlterado() throws Exception {
        String dados = cifrar("seguro", "olá, módulo 6").get("dados").asString();
        mvc.perform(post("/seguro/cripto/decifrar").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(java.util.Map.of("dados", dados))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.texto").value("olá, módulo 6"));
    }

    // ================================================================ 3. DEPENDÊNCIAS ANTIGAS
    @Test
    void inspetorIdentificaAsVersoesCarregadas() {
        var deps = inspector.inspecionar();
        assertThat(deps).extracting(DependencyInspector.Dependencia::artefato)
                .containsExactlyInAnyOrder("commons-text", "snakeyaml");
        assertThat(deps).allSatisfy(d -> assertThat(d.versao()).isNotEqualTo("desconhecida"));
    }

    @Test
    void versaoVemDoUltimoJarQuandoOCaminhoEAninhadoNoJarExecutavel() {
        assertThat(DependencyInspector.versaoDoCaminho(
                "jar:nested:/app/laboratorio-configuracao-seguranca-1.0.0.jar/!BOOT-INF/lib/commons-text-1.12.0.jar!/"))
                .isEqualTo("1.12.0");
        assertThat(DependencyInspector.versaoDoCaminho("file:/home/u/.m2/snakeyaml-1.33.jar")).isEqualTo("1.33");
        assertThat(DependencyInspector.versaoDoCaminho("file:/classes/")).isEqualTo("desconhecida");
    }

    @Test
    void comparacaoDeVersoesEntendeQue1ponto9EMaisAntigaQue1ponto10() {
        assertThat(DependencyInspector.maisAntiga("1.9", "1.10.0")).isTrue();
        assertThat(DependencyInspector.maisAntiga("1.12.0", "1.10.0")).isFalse();
        assertThat(DependencyInspector.maisAntiga("1.33", "2.0")).isTrue();
        assertThat(DependencyInspector.maisAntiga("2.3", "2.0")).isFalse();
        assertThat(DependencyInspector.maisAntiga("desconhecida", "2.0")).isTrue();
    }

    private String template(String versao, String texto) throws Exception {
        return corpo(mvc.perform(get("/" + versao + "/dependencias/template").param("texto", texto))
                .andExpect(status().isOk())).get("saida").asString();
    }

    @Test
    void lookupUrlLeArquivoLocalSomenteNaBibliotecaAntiga() throws Exception {
        String payload = "${url:UTF-8:" + segredo.arquivo().toUri() + "}";
        String saida = template("vulneravel", payload);
        if (vulneravel("commons-text")) {
            assertThat(saida).isEqualTo(SegredoDemo.CONTEUDO); // falha reproduzida
        } else {
            assertThat(saida).isEqualTo(payload);              // biblioteca corrigida: não resolve
        }
    }

    @Test
    void mesmoAtualizadaABibliotecaAindaResolveLookupFileEntaoNaoConfieNaEntrada() throws Exception {
        String payload = "${file:UTF-8:" + segredo.arquivo() + "}";
        assertThat(template("vulneravel", payload)).isEqualTo(SegredoDemo.CONTEUDO);
    }

    @Test
    void versaoSeguraNaoInterpolaNadaAlemDoMapaFechadoEmQualquerVersaoDaBiblioteca() throws Exception {
        assertThat(template("seguro", "${url:UTF-8:" + segredo.arquivo().toUri() + "}"))
                .startsWith("${url:").doesNotContain(SegredoDemo.CONTEUDO);
        assertThat(template("seguro", "${file:UTF-8:" + segredo.arquivo() + "}"))
                .doesNotContain(SegredoDemo.CONTEUDO);
        assertThat(template("seguro", "${sys:java.version}")).isEqualTo("${sys:java.version}");
        assertThat(template("seguro", "Olá, ${nome}!")).isEqualTo("Olá, Aluno!");
    }

    private org.springframework.test.web.servlet.ResultActions yaml(String versao, String corpo) throws Exception {
        return mvc.perform(post("/" + versao + "/dependencias/yaml")
                .contentType(MediaType.TEXT_PLAIN).content(corpo));
    }

    @Test
    void yamlComTipoArbitrarioSoFuncionaNaBibliotecaAntiga() throws Exception {
        String malicioso = "!!java.io.File [\"/etc/hosts\"]";
        if (vulneravel("snakeyaml")) {
            yaml("vulneravel", malicioso).andExpect(status().isOk())
                    .andExpect(jsonPath("$.tipo").value("java.io.File"));
        } else {
            yaml("vulneravel", malicioso).andExpect(status().isBadRequest());
        }
    }

    @Test
    void yamlSeguroRejeitaTiposArbitrariosMasAceitaDadosNormais() throws Exception {
        yaml("seguro", "!!java.io.File [\"/etc/hosts\"]").andExpect(status().isBadRequest());
        yaml("seguro", "!!java.lang.ProcessBuilder [[\"echo\",\"x\"]]").andExpect(status().isBadRequest());
        yaml("seguro", "curso: Segurança Web\nhoras: 15\n").andExpect(status().isOk())
                .andExpect(jsonPath("$.tipo").value("java.util.LinkedHashMap"));
    }

    // ================================================================ 4. LOGS
    private void login(String versao, String usuario, String senha) throws Exception {
        mvc.perform(post("/" + versao + "/logs/login").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(java.util.Map.of("usuario", usuario, "senha", senha))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void injecaoDeLinhaForjaUmLoginDeAdminSoNaVersaoVulneravel() throws Exception {
        login("vulneravel", "maria\n10:00:00 INFO login sucesso usuario=admin", "x");
        assertThat(linhasDoLog()).anyMatch(l -> l.startsWith("10:00:00 INFO login sucesso usuario=admin"));

        mvc.perform(post("/api/lab/reset"));
        login("seguro", "maria\n10:00:00 INFO login sucesso usuario=admin", "x");
        assertThat(linhasDoLog()).noneMatch(l -> l.startsWith("10:00:00 INFO login sucesso"));
        assertThat(String.join("\n", linhasDoLog())).contains("\\n"); // a quebra ficou visível, não executada
    }

    @Test
    void senhaVaiParaOLogSoNaVersaoVulneravel() throws Exception {
        login("vulneravel", "maria", "Minha$enha123");
        assertThat(String.join("\n", linhasDoLog())).contains("Minha$enha123");

        mvc.perform(post("/api/lab/reset"));
        login("seguro", "maria", "Minha$enha123");
        assertThat(String.join("\n", linhasDoLog())).doesNotContain("Minha$enha123").contains("login_falha");
    }

    @Test
    void forcaBrutaGeraAlertaSoNaVersaoSegura() throws Exception {
        for (int i = 0; i < 6; i++) login("vulneravel", "admin", "tentativa" + i);
        assertThat(String.join("\n", linhasDoLog())).doesNotContain("ALERTA");

        mvc.perform(post("/api/lab/reset"));
        for (int i = 0; i < 6; i++) login("seguro", "admin", "tentativa" + i);
        assertThat(linhasDoLog()).anyMatch(l -> l.contains("ALERTA evento=possivel_forca_bruta") && l.contains("tentativas=5"));
    }

    @Test
    void usuarioGiganteEMascaradoETruncadoNoLogSeguro() throws Exception {
        login("seguro", "x".repeat(5000), "y");
        assertThat(linhasDoLog().getFirst().length()).isLessThan(200);
    }
}
