package com.codescanutil.dependencies;

import com.codescanutil.model.DependencyVulnerability;
import com.codescanutil.model.MavenDependency;
import com.codescanutil.model.Severity;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

public class OsvClient {

    private static final String OSV_API_URL = "https://api.osv.dev/v1/query";
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    public OsvClient() {
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();
        this.objectMapper = new ObjectMapper();
    }

    public List<DependencyVulnerability> query(MavenDependency dep) throws IOException {
        List<DependencyVulnerability> results = new ArrayList<>();

        String requestBody = String.format(
            "{\"package\":{\"name\":\"%s\",\"ecosystem\":\"Maven\"},\"version\":\"%s\"}",
            dep.coordinate(), dep.version()
        );

        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(OSV_API_URL))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(15))
                .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                System.err.println("  OSV API returned " + response.statusCode() + " for " + dep.coordinate());
                return results;
            }

            JsonNode root = objectMapper.readTree(response.body());
            JsonNode vulns = root.get("vulns");
            if (vulns == null || !vulns.isArray()) return results;

            for (JsonNode vuln : vulns) {
                String id = vuln.has("id") ? vuln.get("id").asText() : "UNKNOWN";
                String summary = vuln.has("summary") ? vuln.get("summary").asText() : "No description available";
                double cvss = extractCvssScore(vuln);
                String fixedVersion = extractFixedVersion(vuln);

                results.add(new DependencyVulnerability(
                    dep, id, mapCvssToSeverity(cvss), cvss, summary, fixedVersion
                ));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Request interrupted", e);
        }

        return results;
    }

    private double extractCvssScore(JsonNode vuln) {
        JsonNode severity = vuln.get("severity");
        if (severity != null && severity.isArray()) {
            for (JsonNode s : severity) {
                if (s.has("type") && s.get("type").asText().contains("CVSS")) {
                    if (s.has("score")) {
                        String scoreStr = s.get("score").asText();
                        // CVSS vector string — extract base score if it's a vector
                        if (scoreStr.startsWith("CVSS:")) {
                            // Try to find numeric score elsewhere
                            continue;
                        }
                        try {
                            return Double.parseDouble(scoreStr);
                        } catch (NumberFormatException e) {
                            continue; // Not a numeric score, try next severity entry
                        }
                    }
                }
            }
        }

        // Fallback: check database_specific.severity
        JsonNode dbSpecific = vuln.get("database_specific");
        if (dbSpecific != null && dbSpecific.has("severity")) {
            String sev = dbSpecific.get("severity").asText().toUpperCase();
            return switch (sev) {
                case "CRITICAL" -> 9.5;
                case "HIGH" -> 8.0;
                case "MODERATE", "MEDIUM" -> 5.5;
                case "LOW" -> 2.5;
                default -> 0.0;
            };
        }

        return 0.0;
    }

    private String extractFixedVersion(JsonNode vuln) {
        JsonNode affected = vuln.get("affected");
        if (affected == null || !affected.isArray()) return null;

        for (JsonNode aff : affected) {
            JsonNode ranges = aff.get("ranges");
            if (ranges == null || !ranges.isArray()) continue;
            for (JsonNode range : ranges) {
                JsonNode events = range.get("events");
                if (events == null || !events.isArray()) continue;
                for (JsonNode event : events) {
                    if (event.has("fixed")) {
                        return event.get("fixed").asText();
                    }
                }
            }
        }
        return null;
    }

    static Severity mapCvssToSeverity(double score) {
        if (score >= 7.0) return Severity.HIGH;
        if (score >= 4.0) return Severity.MEDIUM;
        if (score > 0.0) return Severity.LOW;
        return Severity.INFO;
    }
}
