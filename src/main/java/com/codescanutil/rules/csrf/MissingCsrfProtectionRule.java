package com.codescanutil.rules.csrf;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.MethodReferenceExpr;

public class MissingCsrfProtectionRule extends AbstractASTRule {

    private static final SecureAlternative FIX = new SecureAlternative(
        "Do not disable CSRF protection for browser-facing endpoints with session-based auth. " +
        "For stateless REST APIs with JWT/token auth, CSRF disable is acceptable — add a comment documenting the rationale.",
        "http.csrf().disable();",
        "// For browser-facing apps: remove csrf().disable()\n" +
        "// For mixed apps: http.csrf(csrf -> csrf.ignoringRequestMatchers(\"/api/**\"))\n" +
        "// For stateless REST APIs with JWT: document rationale\n" +
        "http.csrf(csrf -> csrf.ignoringRequestMatchers(\"/api/**\"));"
    );

    @Override public String id() { return "CX-CSRF-001"; }
    @Override public String name() { return "Missing_CSRF_Protection"; }
    @Override public int cweId() { return 352; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        if (!call.getNameAsString().equals("disable")) return;

        // Pattern 1: csrf().disable()
        if (call.getScope().isPresent() && call.getScope().get() instanceof MethodCallExpr scopeCall) {
            if (scopeCall.getNameAsString().equals("csrf")) {
                reportCsrfDisable(call, ctx);
                return;
            }
        }

        // Pattern 2: Inside a lambda passed to csrf() — csrf(c -> c.disable())
        var parent = call.getParentNode().orElse(null);
        while (parent != null) {
            if (parent instanceof MethodCallExpr parentCall && parentCall.getNameAsString().equals("csrf")) {
                reportCsrfDisable(call, ctx);
                return;
            }
            parent = parent.getParentNode().orElse(null);
        }
    }

    @Override
    public void visit(MethodReferenceExpr methodRef, RuleContext ctx) {
        super.visit(methodRef, ctx);

        // Pattern 3: csrf(AbstractHttpConfigurer::disable)
        if (methodRef.getIdentifier().equals("disable")) {
            String scope = methodRef.getScope().toString();
            if (scope.contains("Configurer") || scope.contains("Csrf")) {
                var parent = methodRef.getParentNode().orElse(null);
                while (parent != null) {
                    if (parent instanceof MethodCallExpr parentCall && parentCall.getNameAsString().equals("csrf")) {
                        reportCsrfDisable(methodRef, ctx);
                        return;
                    }
                    parent = parent.getParentNode().orElse(null);
                }
            }
        }
    }

    private void reportCsrfDisable(com.github.javaparser.ast.Node node, RuleContext ctx) {
        // Check if this is likely a REST API context (all @RestController)
        Severity sev = ctx.hasClassAnnotation("RestController") ? Severity.INFO : Severity.MEDIUM;
        String extra = sev == Severity.INFO
            ? " This may be acceptable for a stateless REST API with token-based auth."
            : "";

        ctx.report(this, node,
            "CSRF protection explicitly disabled in Spring Security configuration." + extra,
            sev, FIX);
    }
}
