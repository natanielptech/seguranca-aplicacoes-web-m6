package br.com.curso.configseg;

import java.time.LocalTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;

/**
 * "Arquivo de log" em memória. Guarda o texto exatamente como a aplicação escreveu e
 * entrega por linhas, como um arquivo de verdade seria lido (separado por \n).
 */
@Component
public class AuditLog {

    private static final int MAX_ENTRADAS = 200;

    private final Deque<String> entradas = new ArrayDeque<>();
    private final Map<String, Integer> falhas = new HashMap<>();

    public synchronized void add(String mensagem) {
        if (entradas.size() >= MAX_ENTRADAS) {
            entradas.removeFirst();
        }
        entradas.addLast(LocalTime.now().truncatedTo(ChronoUnit.SECONDS) + " " + mensagem);
    }

    /** O que um analista veria ao abrir o arquivo: cada \n vira uma nova linha. */
    public synchronized List<String> linhas() {
        return Arrays.asList(String.join("\n", entradas).split("\n"));
    }

    public synchronized int registrarFalha(String chave) {
        return falhas.merge(chave, 1, Integer::sum);
    }

    public synchronized void reset() {
        entradas.clear();
        falhas.clear();
    }
}
