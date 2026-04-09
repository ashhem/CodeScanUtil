package com.codescanutil.rules;

import com.codescanutil.model.Finding;
import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.expr.AnnotationExpr;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class RuleContext {

    private final Path filePath;
    private final CompilationUnit compilationUnit;
    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> classAnnotations = new HashSet<>();
    private final Set<String> imports = new HashSet<>();
    private List<String> sourceLines;

    public RuleContext(Path filePath, CompilationUnit compilationUnit) {
        this.filePath = filePath;
        this.compilationUnit = compilationUnit;
        collectContext();
    }

    private void collectContext() {
        compilationUnit.getImports().forEach(imp -> imports.add(imp.getNameAsString()));
        compilationUnit.findAll(ClassOrInterfaceDeclaration.class).forEach(cls ->
            cls.getAnnotations().forEach(ann -> classAnnotations.add(ann.getNameAsString()))
        );
    }

    public void addFinding(Finding finding) {
        findings.add(finding);
    }

    public void report(Rule rule, Node node, String message, SecureAlternative fix) {
        int line = node.getBegin().map(p -> p.line).orElse(-1);
        int col = node.getBegin().map(p -> p.column).orElse(-1);
        addFinding(new Finding(
            rule.id(), rule.name(), rule.cweId(), rule.defaultSeverity(),
            filePath, line, col,
            message, fix,
            extractCodeSnippet(line)
        ));
    }

    public void report(Rule rule, Node node, String message, Severity severity, SecureAlternative fix) {
        int line = node.getBegin().map(p -> p.line).orElse(-1);
        int col = node.getBegin().map(p -> p.column).orElse(-1);
        addFinding(new Finding(
            rule.id(), rule.name(), rule.cweId(), severity,
            filePath, line, col,
            message, fix,
            extractCodeSnippet(line)
        ));
    }

    private String extractCodeSnippet(int line) {
        if (line <= 0) return "";
        List<String> lines = getSourceLines();
        if (lines == null || lines.isEmpty()) return "";

        int start = Math.max(0, line - 2);
        int end = Math.min(lines.size(), line + 1);
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < end; i++) {
            sb.append(String.format("%4d\u2502 %s%n", i + 1, lines.get(i)));
        }
        return sb.toString();
    }

    private List<String> getSourceLines() {
        if (sourceLines == null) {
            try {
                sourceLines = Files.readAllLines(filePath);
            } catch (IOException e) {
                sourceLines = List.of();
            }
        }
        return sourceLines;
    }

    public Path getFilePath() { return filePath; }
    public CompilationUnit getCompilationUnit() { return compilationUnit; }
    public List<Finding> getFindings() { return List.copyOf(findings); }
    public Set<String> getClassAnnotations() { return classAnnotations; }
    public Set<String> getImports() { return imports; }

    public boolean hasClassAnnotation(String... names) {
        for (String name : names) {
            if (classAnnotations.contains(name)) return true;
        }
        return false;
    }

    public boolean isTestFile() {
        String fileName = filePath.getFileName().toString();
        return fileName.endsWith("Test.java") || fileName.endsWith("Tests.java")
            || fileName.endsWith("Spec.java")
            || filePath.toString().contains("/test/");
    }
}
