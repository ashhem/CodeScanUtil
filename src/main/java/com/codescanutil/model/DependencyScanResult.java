package com.codescanutil.model;

import java.util.ArrayList;
import java.util.List;

public class DependencyScanResult {

    private final List<DependencyVulnerability> vulnerabilities = new ArrayList<>();
    private final List<DependencyLicense> licenses = new ArrayList<>();
    private int dependenciesChecked;
    private int pomFilesFound;
    private boolean networkError;
    private String errorMessage;
    private boolean onlineMode;

    public void addVulnerability(DependencyVulnerability v) {
        vulnerabilities.add(v);
    }

    public void addLicense(DependencyLicense l) {
        licenses.add(l);
    }

    public List<DependencyVulnerability> getVulnerabilities() {
        return List.copyOf(vulnerabilities);
    }

    public List<DependencyLicense> getLicenses() {
        return List.copyOf(licenses);
    }

    public List<DependencyLicense> getNonPermissiveLicenses() {
        return licenses.stream().filter(l -> !l.permissive()).toList();
    }

    public boolean hasVulnerabilities(Severity atOrAbove) {
        return vulnerabilities.stream().anyMatch(v -> v.severity().isAtLeast(atOrAbove));
    }

    public int getDependenciesChecked() { return dependenciesChecked; }
    public void setDependenciesChecked(int n) { this.dependenciesChecked = n; }

    public int getPomFilesFound() { return pomFilesFound; }
    public void setPomFilesFound(int n) { this.pomFilesFound = n; }

    public boolean isNetworkError() { return networkError; }
    public void setNetworkError(boolean networkError) { this.networkError = networkError; }

    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String msg) { this.errorMessage = msg; }

    public boolean isOnlineMode() { return onlineMode; }
    public void setOnlineMode(boolean onlineMode) { this.onlineMode = onlineMode; }
}
