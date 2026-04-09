package com.codescanutil.dependencies;

import com.codescanutil.model.DependencyVulnerability;
import com.codescanutil.model.MavenDependency;
import com.codescanutil.model.Severity;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

public class NvdClient {

    private static final String NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String apiKey;

    public NvdClient(String apiKey) {
        this.apiKey = apiKey;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();
        this.objectMapper = new ObjectMapper();
    }

    public List<DependencyVulnerability> query(MavenDependency dep) throws IOException {
        List<DependencyVulnerability> results = new ArrayList<>();

        // Build CPE match string — NVD uses CPE naming
        String keyword = dep.groupId() + ":" + dep.artifactId() + ":" + dep.version();
        String url = NVD_API_URL + "?keywordSearch=" + URLEncoder.encode(keyword, StandardCharsets.UTF_8)
            + "&keywordExactMatch";

        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("apiKey", apiKey)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(20))
                .GET()
                .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                System.err.println("  NVD API returned " + response.statusCode() + " for " + dep.coordinate());
                return results;
            }

            JsonNode root = objectMapper.readTree(response.body());
            JsonNode vulnerabilities = root.get("vulnerabilities");
            if (vulnerabilities == null || !vulnerabilities.isArray()) return results;

            for (JsonNode vulnWrapper : vulnerabilities) {
                JsonNode cve = vulnWrapper.get("cve");
                if (cve == null) continue;

                String id = cve.has("id") ? cve.get("id").asText() : "UNKNOWN";
                String summary = extractDescription(cve);
                double cvss = extractCvssScore(cve);

                results.add(new DependencyVulnerability(
                    dep, id, OsvClient.mapCvssToSeverity(cvss), cvss, summary, null
                ));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Request interrupted", e);
        }

        return results;
    }

    private String extractDescription(JsonNode cve) {
        JsonNode descriptions = cve.get("descriptions");
        if (descriptions != null && descriptions.isArray()) {
            for (JsonNode desc : descriptions) {
                if (desc.has("lang") && desc.get("lang").asText().equals("en")) {
                    return desc.get("value").asText();
                }
            }
            if (descriptions.size() > 0 && descriptions.get(0).has("value")) {
                return descriptions.get(0).get("value").asText();
            }
        }
        return "No description available";
    }

    private double extractCvssScore(JsonNode cve) {
        JsonNode metrics = cve.get("metrics");
        if (metrics == null) return 0.0;

        // Try CVSS v3.1 first, then v3.0, then v2
        for (String version : List.of("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")) {
            JsonNode metricList = metrics.get(version);
            if (metricList != null && metricList.isArray() && metricList.size() > 0) {
                JsonNode cvssData = metricList.get(0).get("cvssData");
                if (cvssData != null && cvssData.has("baseScore")) {
                    return cvssData.get("baseScore").asDouble();
                }
            }
        }
        return 0.0;
    }
}
