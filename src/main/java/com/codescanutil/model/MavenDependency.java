package com.codescanutil.model;

import java.nio.file.Path;

public record MavenDependency(
    String groupId,
    String artifactId,
    String version,
    Path pomFile
) {
    public String coordinate() {
        return groupId + ":" + artifactId;
    }

    public String gav() {
        return groupId + ":" + artifactId + ":" + version;
    }
}
