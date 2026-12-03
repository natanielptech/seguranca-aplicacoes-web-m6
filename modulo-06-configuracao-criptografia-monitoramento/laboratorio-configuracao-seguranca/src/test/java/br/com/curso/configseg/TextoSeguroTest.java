package br.com.curso.configseg;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class TextoSeguroTest {

    @Test
    void neutralizaQuebrasDeLinhaEControle() {
        assertThat(TextoSeguro.paraLog("a\nb\rc\td")).isEqualTo("a\\nb\\rc\\td");
        assertThat(TextoSeguro.paraLog("a\u0007b")).isEqualTo("a?b");
        assertThat(TextoSeguro.paraLog(null)).isEqualTo("-");
    }

    @Test
    void limitaOTamanho() {
        assertThat(TextoSeguro.paraLog("z".repeat(500))).hasSize(65);
    }

    @Test
    void mascaraSegredosMostrandoSoOFim() {
        assertThat(TextoSeguro.mascarar("SENHA-FICTICIA-123")).isEqualTo("****-123");
        assertThat(TextoSeguro.mascarar("abc")).isEqualTo("****");
        assertThat(TextoSeguro.mascarar(null)).isEqualTo("****");
    }
}
