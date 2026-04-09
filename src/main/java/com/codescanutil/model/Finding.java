package com.codescanutil.model;

import java.nio.file.Path;

public record Finding(
    String ruleId,
    String ruleName,
    int cweId,
    Severity severity,
    Path filePath,
    int line,
    int column,
    String message,
    SecureAlternative fix,
    String codeSnippet
) {}
