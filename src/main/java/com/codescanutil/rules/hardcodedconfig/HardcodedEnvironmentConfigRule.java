package com.codescanutil.rules.hardcodedconfig;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.expr.StringLiteralExpr;

import java.util.Set;
import java.util.regex.Pattern;

public class HardcodedEnvironmentConfigRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-HARDCODE-001";
    private static final String RULE_NAME = "Hardcoded_Environment_Config";
    private static final int CWE_ID = 547;

    // IPv4 pattern — full address (not just partial matches)
    private static final Pattern IPV4_PATTERN = Pattern.compile(
        "\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b"
    );

    // Absolute file paths
    private static final Pattern UNIX_PATH_PATTERN = Pattern.compile(
        "^/(?:home|opt|var|tmp|etc|usr|srv|mnt|root|Users)/\\S+"
    );

    private static final Pattern WINDOWS_PATH_PATTERN = Pattern.compile(
        "^[A-Za-z]:\\\\(?:Users|Program Files|Windows|Temp)\\\\\\S+", Pattern.CASE_INSENSITIVE
    );

    // Internal/private URLs
    private static final Pattern INTERNAL_URL_PATTERN = Pattern.compile(
        "https?://(?:localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|10\\.\\d+\\.\\d+\\.\\d+|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+|192\\.168\\.\\d+\\.\\d+|\\[::1\\])",
        Pattern.CASE_INSENSITIVE
    );

    // Well-known safe IPs to skip
    private static final Set<String> SAFE_IPS = Set.of(
        "0.0.0.0", "255.255.255.255", "255.255.255.0"
    );

    // Well-known safe paths to skip (commonly used in examples/constants)
    private static final Set<String> SAFE_PATH_PREFIXES = Set.of(
        "/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"
    );

    private static final SecureAlternative IP_FIX = new SecureAlternative(
        "Externalize IP addresses and hostnames to configuration. Use environment variables, " +
        "property files, or a service discovery mechanism.",
        "String host = \"192.168.1.100\";",
        "String host = System.getenv(\"SERVICE_HOST\");\n" +
        "// Or: @Value(\"${service.host}\") private String host;"
    );

    private static final SecureAlternative PATH_FIX = new SecureAlternative(
        "Externalize file system paths to configuration. Use environment variables, " +
        "system properties, or relative paths.",
        "String path = \"/opt/app/config/settings.xml\";",
        "String path = System.getProperty(\"app.config.dir\") + \"/settings.xml\";\n" +
        "// Or: @Value(\"${app.config.path}\") private String path;"
    );

    private static final SecureAlternative INTERNAL_URL_FIX = new SecureAlternative(
        "Externalize URLs to configuration. Hardcoded internal URLs break across environments " +
        "and leak infrastructure details.",
        "String url = \"http://192.168.1.50:8080/api\";",
        "String url = System.getenv(\"API_BASE_URL\");\n" +
        "// Or: @Value(\"${api.base-url}\") private String url;"
    );

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(StringLiteralExpr strLit, RuleContext ctx) {
        super.visit(strLit, ctx);

        String value = strLit.getValue();
        if (value == null || value.length() < 4) return;

        // Skip strings inside remediation examples
        if (ASTHelpers.isInsideRemediationExample(strLit)) return;

        // Check for internal/private URLs first (more specific than raw IP)
        if (INTERNAL_URL_PATTERN.matcher(value).find()) {
            ctx.report(this, strLit,
                "Hardcoded internal/private URL detected: infrastructure details should be externalized to configuration.",
                INTERNAL_URL_FIX);
            return;
        }

        // Check for hardcoded IP addresses
        var ipMatcher = IPV4_PATTERN.matcher(value);
        if (ipMatcher.find()) {
            String ip = ipMatcher.group();
            if (!SAFE_IPS.contains(ip) && !isVersionString(value)) {
                ctx.report(this, strLit,
                    "Hardcoded IP address '" + ip + "' detected. Externalize to configuration.",
                    Severity.LOW, IP_FIX);
                return;
            }
        }

        // Check for absolute file system paths
        if (UNIX_PATH_PATTERN.matcher(value).find()) {
            if (!isSafePath(value)) {
                ctx.report(this, strLit,
                    "Hardcoded absolute file path detected. Externalize to configuration.",
                    Severity.LOW, PATH_FIX);
                return;
            }
        }

        if (WINDOWS_PATH_PATTERN.matcher(value).find()) {
            ctx.report(this, strLit,
                "Hardcoded absolute file path detected. Externalize to configuration.",
                Severity.LOW, PATH_FIX);
        }
    }

    private boolean isVersionString(String value) {
        // Strings like "1.0.0.0", "2.17.0" are version numbers, not IPs
        return value.matches("^\\d+\\.\\d+\\.\\d+(\\.\\d+)?$")
            || value.startsWith("v")
            || value.contains("version");
    }

    private boolean isSafePath(String value) {
        for (String safe : SAFE_PATH_PREFIXES) {
            if (value.startsWith(safe)) return true;
        }
        return false;
    }
}
