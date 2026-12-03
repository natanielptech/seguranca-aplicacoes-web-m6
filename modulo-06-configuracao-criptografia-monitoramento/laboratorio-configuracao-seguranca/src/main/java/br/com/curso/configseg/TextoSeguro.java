package br.com.curso.configseg;

/** Utilitários de saneamento para escrever dados do usuário em logs. */
public final class TextoSeguro {
    private TextoSeguro() {}

    /**
     * Neutraliza quebras de linha e caracteres de controle (evita "linha de log forjada")
     * e limita o tamanho (evita encher o disco com entrada gigante).
     */
    public static String paraLog(String valor) {
        if (valor == null) {
            return "-";
        }
        String s = valor.length() > 64 ? valor.substring(0, 64) + "…" : valor;
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> sb.append(Character.isISOControl(c) ? '?' : c);
            }
        }
        return sb.toString();
    }

    /** Mascara um segredo mostrando só os 4 últimos caracteres. */
    public static String mascarar(String segredo) {
        if (segredo == null || segredo.length() <= 4) {
            return "****";
        }
        return "****" + segredo.substring(segredo.length() - 4);
    }
}
