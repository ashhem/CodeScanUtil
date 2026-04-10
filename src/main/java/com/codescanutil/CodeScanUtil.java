package com.codescanutil;

import com.codescanutil.dependencies.DependencyScanner;
import com.codescanutil.model.DependencyScanResult;
import com.codescanutil.model.ScanResult;
import com.codescanutil.model.Severity;
import com.codescanutil.reporting.HtmlReporter;
import com.codescanutil.reporting.Reporter;
import com.codescanutil.rules.RuleRegistry;
import com.codescanutil.scanner.FileCollector;
import com.codescanutil.scanner.ScanEngine;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;

@Command(name = "codescanutil", mixinStandardHelpOptions = true, version = "1.5.0",
    description = "Lightweight static analysis for common Java security vulnerabilities")
public class CodeScanUtil implements Callable<Integer> {

    @Parameters(description = "Files or directories to scan", arity = "1..*")
    private List<Path> targets;

    @Option(names = {"-s", "--severity"}, description = "Minimum severity to report: HIGH, MEDIUM, LOW, INFO",
            defaultValue = "LOW")
    private Severity minSeverity;

    @Option(names = {"-o", "--output"}, description = "Output HTML report file path",
            defaultValue = "report.html")
    private Path outputPath;

    @Option(names = {"--fail-on"}, description = "Fail (exit 1) if findings at this severity or above",
            defaultValue = "HIGH")
    private Severity failOn;

    @Option(names = {"--rules"}, description = "Comma-separated rule IDs to enable (default: all)")
    private String ruleFilter;

    @Option(names = {"--online"}, description = "Enable online dependency vulnerability scanning via OSV.dev/NVD",
            defaultValue = "false")
    private boolean onlineMode;

    @Override
    public Integer call() {
        System.out.println("==========================================");
        System.out.println("CodeScanUtil v1.5.0 — Security Scan");
        System.out.println("==========================================");

        // --- SAST Scan ---
        FileCollector collector = new FileCollector();
        List<Path> javaFiles = collector.collect(targets);

        if (javaFiles.isEmpty()) {
            System.out.println("No Java files found to scan.");
            return 0;
        }

        System.out.println("Scanning " + javaFiles.size() + " Java file(s)...");

        RuleRegistry registry = new RuleRegistry();
        registry.loadAllRules(ruleFilter);

        if (registry.size() == 0) {
            System.err.println("No rules loaded. Check ServiceLoader configuration.");
            return 2;
        }

        System.out.println("Loaded " + registry.size() + " rule(s).");

        ScanEngine engine = new ScanEngine(registry);
        ScanResult result = engine.scan(javaFiles);

        // --- Dependency Scan (license check always, vuln check with --online) ---
        System.out.println("\nChecking dependencies...");
        DependencyScanner depScanner = new DependencyScanner(onlineMode);
        DependencyScanResult depResult = depScanner.scan(targets);
        result.setDependencyScanResult(depResult);

        if (depResult.isNetworkError()) {
            System.err.println("WARNING: " + depResult.getErrorMessage());
        }

        // --- Report ---
        Reporter reporter = new HtmlReporter(outputPath);
        reporter.report(result, minSeverity);

        // --- Console Summary ---
        System.out.println();
        System.out.printf("Scanned %d files (%,d lines) in %.1fs%n",
            result.getFilesScanned(),
            result.getTotalLinesScanned(),
            result.getScanDurationMs() / 1000.0);
        long sastCount = result.getFindings().stream()
            .filter(f -> !f.ruleId().startsWith("CX-SQLQ")).count();
        long sqlCount = result.getFindings().stream()
            .filter(f -> f.ruleId().startsWith("CX-SQLQ")).count();

        System.out.printf("SAST Findings: %d HIGH | %d MEDIUM | %d LOW | %d INFO%n",
            result.getCount(Severity.HIGH),
            result.getCount(Severity.MEDIUM),
            result.getCount(Severity.LOW),
            result.getCount(Severity.INFO));
        if (sqlCount > 0) {
            System.out.printf("SQL Quality: %d issue(s) found%n", sqlCount);
        }

        if (!depResult.getLicenses().isEmpty()) {
            long nonPermissive = depResult.getNonPermissiveLicenses().size();
            System.out.printf("Dependencies: %d checked | %d non-permissive license(s)%n",
                depResult.getDependenciesChecked(), nonPermissive);
        }

        if (onlineMode) {
            System.out.printf("Vulnerabilities: %d found%n", depResult.getVulnerabilities().size());
        }

        System.out.println("Report: " + outputPath.toAbsolutePath());
        System.out.println("==========================================");

        boolean sastFail = result.hasFindings(failOn);
        boolean depFail = result.hasDependencyVulnerabilities(failOn);
        return (sastFail || depFail) ? 1 : 0;
    }

    public static void main(String[] args) {
        int exitCode = new CommandLine(new CodeScanUtil()).execute(args);
        System.exit(exitCode);
    }
}
