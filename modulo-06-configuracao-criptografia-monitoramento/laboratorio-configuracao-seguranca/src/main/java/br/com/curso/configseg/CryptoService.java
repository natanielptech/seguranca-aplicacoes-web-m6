package br.com.curso.configseg;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/** Duas formas de "cifrar": a errada (AES-ECB, chave fixa no código) e a certa (AES-GCM). */
@Service
public class CryptoService {

    /** ERRO DE PROPÓSITO: chave escrita no código-fonte (qualquer um com o repositório a tem). */
    private static final byte[] CHAVE_FIXA = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecureRandom random = new SecureRandom();
    private final SecretKeySpec chaveGcm;

    public CryptoService(@Value("${app.crypto.key:}") String chaveBase64) {
        byte[] bytes;
        if (chaveBase64 == null || chaveBase64.isBlank()) {
            bytes = new byte[32]; // AES-256 aleatória por execução (dados não sobrevivem a um restart)
            random.nextBytes(bytes);
        } else {
            bytes = Base64.getDecoder().decode(chaveBase64);
        }
        this.chaveGcm = new SecretKeySpec(bytes, "AES");
    }

    // ---------------------------------------------------------------- ERRADO
    public byte[] ecbCifrar(String texto) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); // modo sem IV: blocos iguais -> cifra igual
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(CHAVE_FIXA, "AES"));
        return c.doFinal(texto.getBytes(StandardCharsets.UTF_8));
    }

    public String ecbDecifrar(byte[] dados) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(CHAVE_FIXA, "AES"));
        return new String(c.doFinal(dados), StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- CERTO
    /** Formato: IV (12 bytes) || texto cifrado || tag de autenticação (16 bytes). */
    public byte[] gcmCifrar(String texto) throws GeneralSecurityException {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv); // IV novo a cada operação: NUNCA reutilizar com a mesma chave
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, chaveGcm, new GCMParameterSpec(TAG_BITS, iv));
        byte[] ct = c.doFinal(texto.getBytes(StandardCharsets.UTF_8));
        return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
    }

    /** Lança AEADBadTagException se um único bit foi alterado. */
    public String gcmDecifrar(byte[] dados) throws GeneralSecurityException {
        if (dados.length < IV_BYTES + TAG_BITS / 8) {
            throw new GeneralSecurityException("dados curtos demais");
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, chaveGcm, new GCMParameterSpec(TAG_BITS, dados, 0, IV_BYTES));
        return new String(c.doFinal(dados, IV_BYTES, dados.length - IV_BYTES), StandardCharsets.UTF_8);
    }

    /** Divide em blocos de 16 bytes (hex) para a tela mostrar os padrões. */
    public static List<String> blocos(byte[] dados, int inicio, int fim) {
        List<String> out = new ArrayList<>();
        HexFormat hex = HexFormat.of();
        for (int i = inicio; i < fim; i += 16) {
            out.add(hex.formatHex(dados, i, Math.min(i + 16, fim)));
        }
        return out;
    }
}
