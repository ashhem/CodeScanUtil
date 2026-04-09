package com.codescanutil.model;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

public class ScanResult {

    private final List<Finding> findings = new ArrayList<>();
    private final List<Path> scannedFiles = new ArrayList<>();
    private final Map<Severity, Integer> countsBySeverity = new EnumMap<>(Severity.class);
    private Instant scanStart;
    private Instant scanEnd;
    private int filesScanned;
    private int totalLinesScanned;
    private DependencyScanResult dependencyScanResult;

    public void addFinding(Finding finding) {
        findings.add(finding);
        countsBySeverity.merge(finding.severity(), 1, Integer::sum);
    }

    public void addFindings(List<Finding> newFindings) {
        newFindings.forEach(this::addFinding);
    }

    public boolean hasFindings(Severity atOrAbove) {
        return findings.stream().anyMatch(f -> f.severity().isAtLeast(atOrAbove));
    }

    public List<Finding> getFindings() {
        return List.copyOf(findings);
    }

    public List<Finding> getFindings(Severity minSeverity) {
        return findings.stream()
                .filter(f -> f.severity().isAtLeast(minSeverity))
                .toList();
    }

    public Map<Severity, Integer> getCountsBySeverity() {
        return Map.copyOf(countsBySeverity);
    }

    public int getCount(Severity severity) {
        return countsBySeverity.getOrDefault(severity, 0);
    }

    public int getTotalCount() {
        return findings.size();
    }

    public Instant getScanStart() { return scanStart; }
    public void setScanStart(Instant scanStart) { this.scanStart = scanStart; }

    public Instant getScanEnd() { return scanEnd; }
    public void setScanEnd(Instant scanEnd) { this.scanEnd = scanEnd; }

    public int getFilesScanned() { return filesScanned; }
    public void setFilesScanned(int filesScanned) { this.filesScanned = filesScanned; }

    public long getScanDurationMs() {
        if (scanStart == null || scanEnd == null) return 0;
        return scanEnd.toEpochMilli() - scanStart.toEpochMilli();
    }

    public List<Path> getScannedFiles() { return List.copyOf(scannedFiles); }
    public void addScannedFile(Path file) { scannedFiles.add(file); }

    public int getTotalLinesScanned() { return totalLinesScanned; }
    public void addLinesScanned(int lines) { this.totalLinesScanned += lines; }

    public DependencyScanResult getDependencyScanResult() { return dependencyScanResult; }
    public void setDependencyScanResult(DependencyScanResult result) { this.dependencyScanResult = result; }

    public boolean hasDependencyVulnerabilities(Severity atOrAbove) {
        return dependencyScanResult != null && dependencyScanResult.hasVulnerabilities(atOrAbove);
    }
}
