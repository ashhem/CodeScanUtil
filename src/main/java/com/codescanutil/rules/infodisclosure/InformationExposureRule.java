package com.codescanutil.rules.infodisclosure;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.comments.BlockComment;
import com.github.javaparser.ast.comments.JavadocComment;
import com.github.javaparser.ast.comments.LineComment;
import com.github.javaparser.ast.expr.StringLiteralExpr;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

public class InformationExposureRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-INFO-001";
    private static final String RULE_NAME = "Information_Exposure";
    private static final int CWE_ID = 200;

    private static final String SENSITIVE_TERMS_FILE = ".codescanutil-sensitive-terms.txt";

    // Internal domain patterns
    private static final Pattern INTERNAL_DOMAIN_PATTERN = Pattern.compile(
        "\\b[a-zA-Z0-9.-]+\\.(?:internal|local|corp|intranet|private|lan|home\\.arpa)\\b",
        Pattern.CASE_INSENSITIVE
    );

    // Internal email pattern (emails at internal domains)
    private static final Pattern INTERNAL_EMAIL_PATTERN = Pattern.compile(
        "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.(?:internal|local|corp|intranet|private)\\b",
        Pattern.CASE_INSENSITIVE
    );

    // Confidentiality markers in comments — multi-word phrases to avoid false positives
    // on common code terms like "SecretKey", "restricted access", etc.
    private static final Set<String> CONFIDENTIALITY_MARKERS = Set.of(
        "company confidential", "strictly confidential", "private and confidential",
        "confidential information", "proprietary and confidential",
        "internal use only", "do not distribute", "not for distribution",
        "do not share", "trade secret", "classified information",
        "under nda", "non-disclosure"
    );

    // TODO/FIXME with sensitive info patterns
    private static final Pattern TODO_SENSITIVE_PATTERN = Pattern.compile(
        "(?:TODO|FIXME|HACK|XXX).*(?:password|secret|key|token|credential|auth)",
        Pattern.CASE_INSENSITIVE
    );

    private static final SecureAlternative DOMAIN_FIX = new SecureAlternative(
        "Remove internal domain names from source code. Externalize to configuration " +
        "or use generic placeholders in documentation.",
        "String endpoint = \"https://api.mycompany.internal/v2/users\";",
        "String endpoint = System.getenv(\"API_ENDPOINT\");\n" +
        "// Or: @Value(\"${api.endpoint}\") private String endpoint;"
    );

    private static final SecureAlternative EMAIL_FIX = new SecureAlternative(
        "Remove internal email addresses from source code. Use configuration or " +
        "generic placeholders.",
        "String admin = \"john.doe@company.internal\";",
        "String admin = System.getenv(\"ADMIN_EMAIL\");"
    );

    private static final SecureAlternative COMMENT_FIX = new SecureAlternative(
        "Remove confidentiality markers and sensitive information from source code comments. " +
        "Source code should not contain information that contradicts its distribution terms.",
        "// CONFIDENTIAL: This implements the proprietary XYZ algorithm",
        "// Implements the XYZ algorithm\n" +
        "// (Document confidentiality in LICENSE or NOTICE files, not in code comments)"
    );

    private static final SecureAlternative TERM_FIX = new SecureAlternative(
        "Remove organization-specific names, project codenames, and client identifiers from source code. " +
        "These can be replaced with generic terms or externalized to configuration.",
        "String project = \"Project Nighthawk for AcmeCorp\";",
        "String project = System.getenv(\"PROJECT_NAME\");"
    );

    private Set<String> plainTerms;
    private List<Pattern> wildcardPatterns;
    private List<String> wildcardOriginals;

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void apply(RuleContext ctx) {
        loadSensitiveTerms(ctx);
        super.apply(ctx);
        checkComments(ctx);
    }

    @Override
    public void visit(StringLiteralExpr strLit, RuleContext ctx) {
        super.visit(strLit, ctx);

        String value = strLit.getValue();
        if (value == null || value.length() < 5) return;

        // Skip strings inside remediation examples or constant definitions (rule configs)
        if (ASTHelpers.isInsideRemediationExample(strLit)) return;
        if (ASTHelpers.isInsideConstantDefinition(strLit)) return;

        // Check for internal domain names
        if (INTERNAL_DOMAIN_PATTERN.matcher(value).find()) {
            ctx.report(this, strLit,
                "Internal domain name detected in string literal. This exposes internal infrastructure details.",
                DOMAIN_FIX);
            return;
        }

        // Check for internal email addresses
        if (INTERNAL_EMAIL_PATTERN.matcher(value).find()) {
            ctx.report(this, strLit,
                "Internal email address detected in string literal.",
                EMAIL_FIX);
            return;
        }

        // Check for custom sensitive terms (plain and wildcard)
        String matched = matchSensitiveTerm(value);
        if (matched != null) {
            ctx.report(this, strLit,
                "Sensitive term '" + matched + "' detected in string literal. " +
                "Review if this should be in source code.",
                Severity.LOW, TERM_FIX);
        }
    }

    private void checkComments(RuleContext ctx) {
        // Check all comments in the compilation unit
        ctx.getCompilationUnit().getAllComments().forEach(comment -> {
            String text = comment.getContent().toLowerCase().trim();

            // Check for confidentiality markers — only flag when the marker appears
            // as a declaration (near the start of a comment or as a standalone phrase),
            // not when it's part of a code description like "check for confidentiality"
            for (String marker : CONFIDENTIALITY_MARKERS) {
                if (text.contains(marker) && isConfidentialityDeclaration(text, marker)) {
                    ctx.report(this, comment.getCommentedNode().orElse(ctx.getCompilationUnit()),
                        "Confidentiality marker '" + marker + "' found in code comment. " +
                        "If the code is distributed, this marker contradicts the distribution.",
                        Severity.INFO, COMMENT_FIX);
                    return;
                }
            }

            // Check for TODOs containing sensitive references
            if (TODO_SENSITIVE_PATTERN.matcher(text).find()) {
                ctx.report(this, comment.getCommentedNode().orElse(ctx.getCompilationUnit()),
                    "TODO/FIXME comment references sensitive information (password, secret, key, etc.).",
                    Severity.LOW, COMMENT_FIX);
                return;
            }

            // Check custom sensitive terms in comments (plain and wildcard)
            String matchedTerm = matchSensitiveTerm(text);
            if (matchedTerm != null) {
                ctx.report(this, comment.getCommentedNode().orElse(ctx.getCompilationUnit()),
                    "Sensitive term '" + matchedTerm + "' detected in code comment.",
                    Severity.LOW, TERM_FIX);
            }
        });
    }

    private void loadSensitiveTerms(RuleContext ctx) {
        if (plainTerms != null) return; // Already loaded
        plainTerms = new HashSet<>();
        wildcardPatterns = new ArrayList<>();
        wildcardOriginals = new ArrayList<>();

        List<String> rawTerms = new ArrayList<>();

        // Look for the sensitive terms file in the scanned file's directory hierarchy
        Path current = ctx.getFilePath().toAbsolutePath().getParent();
        while (current != null) {
            Path termsFile = current.resolve(SENSITIVE_TERMS_FILE);
            if (Files.exists(termsFile)) {
                rawTerms.addAll(readTermsFile(termsFile));
                break;
            }
            current = current.getParent();
        }

        // Also check current working directory if nothing found above
        if (rawTerms.isEmpty()) {
            Path cwdTerms = Paths.get(SENSITIVE_TERMS_FILE);
            if (Files.exists(cwdTerms)) {
                rawTerms.addAll(readTermsFile(cwdTerms));
            }
        }

        // Separate plain terms from wildcard patterns
        for (String term : rawTerms) {
            if (term.contains("*") || term.contains("?")) {
                // Convert glob to regex: * -> .*, ? -> ., escape dots
                String regex = term.replace(".", "\\.")
                                   .replace("*", ".*")
                                   .replace("?", ".");
                wildcardPatterns.add(Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
                wildcardOriginals.add(term);
            } else {
                plainTerms.add(term);
            }
        }

        if (!rawTerms.isEmpty()) {
            System.out.println("Loaded " + rawTerms.size() + " sensitive term(s) from " + SENSITIVE_TERMS_FILE
                + " (" + plainTerms.size() + " plain, " + wildcardPatterns.size() + " wildcard)");
        }
    }

    private List<String> readTermsFile(Path path) {
        List<String> terms = new ArrayList<>();
        try {
            List<String> lines = Files.readAllLines(path);
            for (String line : lines) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                    terms.add(trimmed);
                }
            }
        } catch (IOException e) {
            System.err.println("Warning: Could not read " + path + ": " + e.getMessage());
        }
        return terms;
    }

    private String matchSensitiveTerm(String text) {
        if (plainTerms == null) return null;
        String textLower = text.toLowerCase();

        // Check plain terms (case-insensitive contains)
        for (String term : plainTerms) {
            if (textLower.contains(term.toLowerCase())) {
                return term;
            }
        }

        // Check wildcard patterns
        for (int i = 0; i < wildcardPatterns.size(); i++) {
            if (wildcardPatterns.get(i).matcher(text).find()) {
                return wildcardOriginals.get(i);
            }
        }

        return null;
    }

    private boolean isConfidentialityDeclaration(String commentText, String marker) {
        int idx = commentText.indexOf(marker);
        if (idx < 0) return false;

        // Flag if the marker appears near the start of the comment (within first 30 chars)
        // e.g., "// CONFIDENTIAL: this code is ..."
        if (idx <= 30) return true;

        // Flag if preceded by words that indicate a declaration
        String before = commentText.substring(Math.max(0, idx - 20), idx).trim();
        if (before.endsWith("is") || before.endsWith("and") || before.endsWith("&")
            || before.endsWith("-") || before.isEmpty()) {
            return true;
        }

        // Skip if preceded by words indicating description/code logic
        // e.g., "check for confidentiality", "detect confidential markers"
        return !before.contains("check") && !before.contains("detect") && !before.contains("search")
            && !before.contains("scan") && !before.contains("find") && !before.contains("match")
            && !before.contains("look") && !before.contains("flag") && !before.contains("marker");
    }
}
