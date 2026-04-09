package com.codescanutil.model;

public record DependencyLicense(
    MavenDependency dependency,
    String licenseName,
    String licenseUrl,
    boolean permissive,
    String source
) {}
