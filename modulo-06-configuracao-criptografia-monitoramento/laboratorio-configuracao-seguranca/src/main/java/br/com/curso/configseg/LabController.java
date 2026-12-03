package br.com.curso.configseg;

import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Apoio ao laboratório (não faz parte do "sistema"): reset, versões e leitura do log. */
@RestController
@RequestMapping("/api/lab")
public class LabController {

    private final AuditLog auditLog;
    private final SegredoDemo segredo;
    private final DependencyInspector inspector;

    public LabController(AuditLog auditLog, SegredoDemo segredo, DependencyInspector inspector) {
        this.auditLog = auditLog;
        this.segredo = segredo;
        this.inspector = inspector;
    }

    @PostMapping("/reset")
    public Map<String, String> reset() {
        auditLog.reset();
        return Map.of("status", "ok");
    }

    @GetMapping("/info")
    public Map<String, String> info() {
        return Map.of(
                "javaVersion", System.getProperty("java.version"),
                "arquivoSegredo", segredo.arquivo().toUri().toString(),
                "conteudoSegredo", SegredoDemo.CONTEUDO);
    }

    @GetMapping("/dependencias")
    public List<DependencyInspector.Dependencia> dependencias() {
        return inspector.inspecionar();
    }

    @GetMapping("/logs")
    public Map<String, List<String>> logs() {
        return Map.of("linhas", auditLog.linhas());
    }
}
