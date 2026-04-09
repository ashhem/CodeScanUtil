package com.codescanutil.dependencies;

import com.codescanutil.model.DependencyLicense;
import com.codescanutil.model.DependencyScanResult;
import com.codescanutil.model.DependencyVulnerability;
import com.codescanutil.model.MavenDependency;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Stream;

public class DependencyScanner {

    private final PomParser pomParser;
    private final boolean onlineMode;

    public DependencyScanner(boolean onlineMode) {
        this.pomParser = new PomParser();
        this.onlineMode = onlineMode;
    }

    public DependencyScanResult scan(List<Path> targets) {
        DependencyScanResult result = new DependencyScanResult();
        result.setOnlineMode(onlineMode);

        // Step 1: Find pom.xml files
        Set<Path> pomFiles = findPomFiles(targets);
        result.setPomFilesFound(pomFiles.size());

        if (pomFiles.isEmpty()) {
            System.out.println("  No pom.xml files found.");
            return result;
        }

        System.out.println("  Found " + pomFiles.size() + " pom.xml file(s).");

        // Step 2: Parse dependencies from all pom.xml files
        Map<String, MavenDependency> uniqueDeps = new LinkedHashMap<>();
        for (Path pomFile : pomFiles) {
            List<MavenDependency> deps = pomParser.parse(pomFile);
            for (MavenDependency dep : deps) {
                uniqueDeps.putIfAbsent(dep.gav(), dep);
            }
        }
        result.setDependenciesChecked(uniqueDeps.size());
        System.out.println("  Found " + uniqueDeps.size() + " unique dependencies.");

        // Step 3: Check licenses (always — offline or online)
        LicenseChecker licenseChecker = new LicenseChecker(onlineMode);
        System.out.print("  Checking licenses");
        for (MavenDependency dep : uniqueDeps.values()) {
            DependencyLicense license = licenseChecker.checkLicense(dep);
            result.addLicense(license);
            System.out.print(".");
        }
        System.out.println(" done.");

        // Step 4: Check vulnerabilities (online only)
        if (onlineMode) {
            checkVulnerabilities(uniqueDeps.values(), result);
        }

        return result;
    }

    private void checkVulnerabilities(Collection<MavenDependency> deps, DependencyScanResult result) {
        OsvClient osvClient = new OsvClient();
        String nvdApiKey = System.getenv("NVD_API_KEY");
        NvdClient nvdClient = (nvdApiKey != null && !nvdApiKey.isBlank()) ? new NvdClient(nvdApiKey) : null;

        System.out.print("  Checking vulnerabilities (OSV");
        if (nvdClient != null) System.out.print(" + NVD");
        System.out.print(")");

        for (MavenDependency dep : deps) {
            try {
                // Query OSV first
                List<DependencyVulnerability> osvResults = osvClient.query(dep);
                osvResults.forEach(result::addVulnerability);

                // If OSV returned nothing and NVD key is available, try NVD
                if (osvResults.isEmpty() && nvdClient != null) {
                    try {
                        List<DependencyVulnerability> nvdResults = nvdClient.query(dep);
                        nvdResults.forEach(result::addVulnerability);
                    } catch (IOException e) {
                        // NVD failure is not critical — just skip
                        System.err.println("\n  NVD query failed for " + dep.coordinate() + ": " + e.getMessage());
                    }
                }

                System.out.print(".");
            } catch (IOException e) {
                // Network failure — stop trying remaining deps
                System.err.println("\n  Network error: " + e.getMessage());
                result.setNetworkError(true);
                result.setErrorMessage("Network unavailable — vulnerability scan incomplete. " + e.getMessage());
                break;
            }
        }
        System.out.println(" done.");
    }

    private Set<Path> findPomFiles(List<Path> targets) {
        Set<Path> pomFiles = new LinkedHashSet<>();

        for (Path target : targets) {
            Path absTarget = target.toAbsolutePath().normalize();

            // Search within the target directory for pom.xml files
            if (Files.isDirectory(absTarget)) {
                try (Stream<Path> walk = Files.walk(absTarget)) {
                    walk.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString().equals("pom.xml"))
                        .map(p -> p.toAbsolutePath().normalize())
                        .forEach(pomFiles::add);
                } catch (IOException e) {
                    System.err.println("Warning: Could not scan for pom.xml in " + absTarget);
                }
            }

            // Walk up from the target to find the nearest ancestor pom.xml
            Path current = Files.isDirectory(absTarget) ? absTarget : absTarget.getParent();
            while (current != null) {
                Path pom = current.resolve("pom.xml");
                if (Files.exists(pom)) {
                    pomFiles.add(pom.toAbsolutePath().normalize());
                    break;
                }
                current = current.getParent();
            }
        }

        return pomFiles;
    }
}
