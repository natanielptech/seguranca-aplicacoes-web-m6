package br.com.curso.configseg;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/** Cabeçalhos HTTP: a versão vulnerável "fala demais"; a segura endurece a resposta. */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new HandlerInterceptor() {
            @Override
            public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) {
                // Informação que ajuda o atacante a escolher o exploit certo
                res.setHeader("Server", "Apache Tomcat/9.0.30 (simulado)");
                res.setHeader("X-Powered-By", "Spring Boot 2.2 / Java 8 (simulado)");
                return true;
            }
        }).addPathPatterns("/vulneravel/**");

        registry.addInterceptor(new HandlerInterceptor() {
            @Override
            public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) {
                res.setHeader("X-Content-Type-Options", "nosniff");
                res.setHeader("X-Frame-Options", "DENY");
                res.setHeader("Referrer-Policy", "no-referrer");
                res.setHeader("Cache-Control", "no-store");
                res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
                // HSTS só tem efeito sobre HTTPS; em produção fica atrás do TLS
                res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
                return true;
            }
        }).addPathPatterns("/seguro/**");
    }
}
