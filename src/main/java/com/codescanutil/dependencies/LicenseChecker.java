package com.codescanutil.dependencies;

import com.codescanutil.model.DependencyLicense;
import com.codescanutil.model.MavenDependency;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public class LicenseChecker {

    private static final Set<String> NON_PERMISSIVE_PATTERNS = Set.of(
        "GPL-2.0", "GPL-3.0", "GPLv2", "GPLv3",
        "GNU General Public License",
        "AGPL", "Affero",
        "SSPL", "Server Side Public License",
        "EUPL", "European Union Public License",
        "CC-BY-SA", "Creative Commons Attribution ShareAlike"
    );

    private static final Set<String> PERMISSIVE_OVERRIDES = Set.of(
        "LGPL", "Lesser General Public License",
        "GNU Lesser", "LGPL-2.1", "LGPL-3.0"
    );

    private static final Set<String> KNOWN_PERMISSIVE = Set.of(
        "Apache", "MIT", "BSD", "ISC", "Zlib", "Unlicense", "CC0",
        "WTFPL", "MPL", "Mozilla Public License",
        "Eclipse Public License", "EPL",
        "CDDL", "Common Development"
    );

    private final boolean onlineMode;
    private HttpClient httpClient;

    public LicenseChecker(boolean onlineMode) {
        this.onlineMode = onlineMode;
        if (onlineMode) {
            this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        }
    }

    public DependencyLicense checkLicense(MavenDependency dep) {
        // Try online first if enabled
        if (onlineMode) {
            DependencyLicense online = checkOnline(dep);
            if (online != null) return online;
        }

        // Fallback to local Maven cache
        DependencyLicense cached = checkLocalCache(dep);
        if (cached != null) return cached;

        // Unknown
        return new DependencyLicense(dep, "Unknown", null, true, "unknown");
    }

    private DependencyLicense checkOnline(MavenDependency dep) {
        String pomUrl = String.format(
            "https://repo.maven.apache.org/maven2/%s/%s/%s/%s-%s.pom",
            dep.groupId().replace('.', '/'), dep.artifactId(),
            dep.version(), dep.artifactId(), dep.version()
        );

        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(pomUrl))
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

            HttpResponse<InputStream> response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
            if (response.statusCode() == 200) {
                return parseLicenseFromPom(dep, response.body(), "maven-central");
            }
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            // Fall through to cache
        }
        return null;
    }

    private DependencyLicense checkLocalCache(MavenDependency dep) {
        String m2Home = System.getProperty("user.home") + "/.m2/repository";
        Path pomPath = Paths.get(m2Home,
            dep.groupId().replace('.', '/'),
            dep.artifactId(),
            dep.version(),
            dep.artifactId() + "-" + dep.version() + ".pom"
        );

        if (Files.exists(pomPath)) {
            try (InputStream is = Files.newInputStream(pomPath)) {
                return parseLicenseFromPom(dep, is, "local-cache");
            } catch (IOException e) {
                System.err.println("Warning: Could not read cached POM for " + dep.coordinate() + ": " + e.getMessage());
            }
        }
        return null;
    }

    private DependencyLicense parseLicenseFromPom(MavenDependency dep, InputStream pomStream, String source) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            Document doc = builder.parse(pomStream);

            NodeList licenseNodes = doc.getElementsByTagName("license");
            if (licenseNodes.getLength() == 0) {
                // Check parent POM — but we'll just mark as unknown for simplicity
                return null;
            }

            List<String> licenseNames = new ArrayList<>();
            String licenseUrl = null;

            for (int i = 0; i < licenseNodes.getLength(); i++) {
                Element license = (Element) licenseNodes.item(i);
                NodeList nameNodes = license.getElementsByTagName("name");
                NodeList urlNodes = license.getElementsByTagName("url");

                if (nameNodes.getLength() > 0) {
                    licenseNames.add(nameNodes.item(0).getTextContent().trim());
                }
                if (urlNodes.getLength() > 0 && licenseUrl == null) {
                    licenseUrl = urlNodes.item(0).getTextContent().trim();
                }
            }

            if (licenseNames.isEmpty()) return null;

            String combinedName = String.join(" + ", licenseNames);
            boolean permissive = isPermissive(combinedName);

            return new DependencyLicense(dep, combinedName, licenseUrl, permissive, source);
        } catch (IOException | javax.xml.parsers.ParserConfigurationException | org.xml.sax.SAXException e) {
            return null;
        }
    }

    private boolean isPermissive(String licenseName) {
        String upper = licenseName.toUpperCase();

        // Check permissive overrides first (LGPL is permissive as library dep)
        for (String override : PERMISSIVE_OVERRIDES) {
            if (upper.contains(override.toUpperCase())) return true;
        }

        // Check non-permissive patterns
        for (String pattern : NON_PERMISSIVE_PATTERNS) {
            if (upper.contains(pattern.toUpperCase())) return false;
        }

        // Check known permissive
        for (String known : KNOWN_PERMISSIVE) {
            if (upper.contains(known.toUpperCase())) return true;
        }

        // Unknown — assume permissive but mark for review
        return true;
    }
}
