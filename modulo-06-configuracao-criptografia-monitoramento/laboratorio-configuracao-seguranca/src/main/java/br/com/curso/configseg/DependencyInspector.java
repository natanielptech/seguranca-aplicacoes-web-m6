package br.com.curso.configseg;

import java.security.CodeSource;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.stereotype.Component;

/**
 * "SCA de bolso": descobre a versão REAL carregada de cada biblioteca (pelo nome do .jar)
 * e compara com um pequeno catálogo de CVEs conhecidas. É o que o OWASP Dependency-Check
 * e o Dependabot fazem, só que em escala de laboratório.
 */
@Component
public class DependencyInspector {

    public record Dependencia(String artefato, String versao, String cve, String cvss,
                              String corrigidaEm, boolean vulneravel, String descricao) {}

    private record Catalogo(String artefato, Class<?> classe, String cve, String cvss,
                            String corrigidaEm, String descricao) {}

    private static final Pattern JAR = Pattern.compile("-(\\d[^/]*?)\\.jar");

    private final List<Catalogo> catalogo = List.of(
            new Catalogo("commons-text", org.apache.commons.text.StringSubstitutor.class,
                    "CVE-2022-42889 (Text4Shell)", "9.8", "1.10.0",
                    "Interpolação de ${...} executa lookups (script, dns, url) a partir de texto do usuário."),
            new Catalogo("snakeyaml", org.yaml.snakeyaml.Yaml.class,
                    "CVE-2022-1471", "9.8", "2.0",
                    "Yaml.load() instancia classes Java arbitrárias escolhidas pelo atacante."));

    public List<Dependencia> inspecionar() {
        List<Dependencia> lista = new ArrayList<>();
        for (Catalogo c : catalogo) {
            String versao = versaoDe(c.classe());
            lista.add(new Dependencia(c.artefato(), versao, c.cve(), c.cvss(), c.corrigidaEm(),
                    maisAntiga(versao, c.corrigidaEm()), c.descricao()));
        }
        return lista;
    }

    static String versaoDe(Class<?> classe) {
        try {
            CodeSource src = classe.getProtectionDomain().getCodeSource();
            if (src != null) {
                return versaoDoCaminho(src.getLocation().toString());
            }
        } catch (RuntimeException ignored) {
            // cai no valor padrão abaixo
        }
        return "desconhecida";
    }

    /**
     * Extrai a versão do nome do .jar. Num jar executável o caminho é aninhado
     * (app-1.0.0.jar!/BOOT-INF/lib/commons-text-1.12.0.jar), então vale o ÚLTIMO .jar.
     */
    static String versaoDoCaminho(String caminho) {
        Matcher m = JAR.matcher(caminho);
        String ultima = null;
        while (m.find()) {
            ultima = m.group(1);
        }
        return ultima != null ? ultima : "desconhecida";
    }

    /** Compara versões numéricas (1.9 < 1.10.0). Versão desconhecida é tratada como vulnerável. */
    static boolean maisAntiga(String versao, String corrigida) {
        if ("desconhecida".equals(versao)) {
            return true;
        }
        int[] a = numeros(versao);
        int[] b = numeros(corrigida);
        for (int i = 0; i < Math.max(a.length, b.length); i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            if (x != y) {
                return x < y;
            }
        }
        return false;
    }

    private static int[] numeros(String v) {
        String[] partes = v.split("[.\\-]");
        List<Integer> out = new ArrayList<>();
        for (String p : partes) {
            if (p.matches("\\d+")) {
                out.add(Integer.parseInt(p));
            } else {
                break;
            }
        }
        return out.stream().mapToInt(Integer::intValue).toArray();
    }
}
