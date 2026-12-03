package br.com.curso.configseg;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.springframework.stereotype.Component;

/**
 * Cria um arquivo temporário com um "segredo" fictício. É o alvo que a falha das
 * bibliotecas antigas consegue ler, sem tocar em nenhum arquivo real da máquina.
 */
@Component
public class SegredoDemo {

    public static final String CONTEUDO = "SEGREDO-FICTICIO-DO-LABORATORIO";

    private final Path arquivo;

    public SegredoDemo() throws IOException {
        this.arquivo = Files.createTempFile("segredo-demo-", ".txt");
        Files.writeString(arquivo, CONTEUDO);
        arquivo.toFile().deleteOnExit();
    }

    public Path arquivo() {
        return arquivo;
    }
}
