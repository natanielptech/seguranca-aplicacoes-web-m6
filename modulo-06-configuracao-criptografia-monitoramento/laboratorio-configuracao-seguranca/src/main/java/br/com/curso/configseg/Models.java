package br.com.curso.configseg;

/** DTOs simples do laboratório. */
public final class Models {
    private Models() {}

    public record CifrarRequest(String texto) {}

    public record DecifrarRequest(String dados) {}

    public record LoginRequest(String usuario, String senha) {}
}
