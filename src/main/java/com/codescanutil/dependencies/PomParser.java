package com.codescanutil.dependencies;

import com.codescanutil.model.MavenDependency;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class PomParser {

    private static final Set<String> SKIP_SCOPES = Set.of("test", "provided");

    public List<MavenDependency> parse(Path pomFile) {
        List<MavenDependency> dependencies = new ArrayList<>();
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            Document doc = builder.parse(pomFile.toFile());
            doc.getDocumentElement().normalize();

            Map<String, String> properties = parseProperties(doc);

            // Parse parent version if present
            NodeList parentNodes = doc.getElementsByTagName("parent");
            if (parentNodes.getLength() > 0) {
                Element parent = (Element) parentNodes.item(0);
                String parentVersion = getChildText(parent, "version");
                if (parentVersion != null) {
                    properties.put("project.parent.version", parentVersion);
                    properties.put("parent.version", parentVersion);
                }
            }

            // Parse project version
            NodeList projectVersionNodes = doc.getDocumentElement().getElementsByTagName("version");
            for (int i = 0; i < projectVersionNodes.getLength(); i++) {
                if (projectVersionNodes.item(i).getParentNode() == doc.getDocumentElement()) {
                    properties.put("project.version", projectVersionNodes.item(i).getTextContent().trim());
                    break;
                }
            }

            // Parse dependencies
            NodeList depNodes = doc.getElementsByTagName("dependency");
            for (int i = 0; i < depNodes.getLength(); i++) {
                Element dep = (Element) depNodes.item(i);

                String groupId = resolveProperty(getChildText(dep, "groupId"), properties);
                String artifactId = resolveProperty(getChildText(dep, "artifactId"), properties);
                String version = resolveProperty(getChildText(dep, "version"), properties);
                String scope = getChildText(dep, "scope");

                if (groupId == null || artifactId == null) continue;
                if (version == null || version.contains("${")) continue;
                if (scope != null && SKIP_SCOPES.contains(scope.toLowerCase())) continue;

                dependencies.add(new MavenDependency(groupId, artifactId, version, pomFile));
            }
        } catch (IOException | javax.xml.parsers.ParserConfigurationException | org.xml.sax.SAXException e) {
            System.err.println("Warning: Could not parse " + pomFile + ": " + e.getMessage());
        }
        return dependencies;
    }

    private Map<String, String> parseProperties(Document doc) {
        Map<String, String> props = new HashMap<>();
        NodeList propNodes = doc.getElementsByTagName("properties");
        if (propNodes.getLength() > 0) {
            Element propsElement = (Element) propNodes.item(0);
            NodeList children = propsElement.getChildNodes();
            for (int i = 0; i < children.getLength(); i++) {
                if (children.item(i) instanceof Element child) {
                    props.put(child.getTagName(), child.getTextContent().trim());
                }
            }
        }
        return props;
    }

    private String resolveProperty(String value, Map<String, String> properties) {
        if (value == null) return null;
        value = value.trim();
        while (value.contains("${")) {
            int start = value.indexOf("${");
            int end = value.indexOf("}", start);
            if (end < 0) break;
            String propName = value.substring(start + 2, end);
            String propValue = properties.get(propName);
            if (propValue == null) return value; // Unresolved
            value = value.substring(0, start) + propValue + value.substring(end + 1);
        }
        return value;
    }

    private String getChildText(Element parent, String tagName) {
        NodeList nodes = parent.getElementsByTagName(tagName);
        for (int i = 0; i < nodes.getLength(); i++) {
            if (nodes.item(i).getParentNode() == parent) {
                return nodes.item(i).getTextContent().trim();
            }
        }
        return null;
    }
}
