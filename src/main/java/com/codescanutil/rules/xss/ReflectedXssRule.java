package com.codescanutil.rules.xss;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.codescanutil.util.TaintTracker;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class ReflectedXssRule extends AbstractASTRule {

    private static final Set<String> XSS_SANITIZERS = Set.of(
        "escapeHtml", "htmlEscape", "encodeForHTML", "forHtml",
        "encode", "escape", "sanitize"
    );

    private static final Set<String> RESPONSE_WRITE_METHODS = Set.of(
        "print", "println", "write", "append"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Encode output before writing to HTTP response. Use OWASP Java Encoder, " +
        "Spring HtmlUtils, or Apache Commons StringEscapeUtils.",
        "response.getWriter().print(userInput);",
        "response.getWriter().print(HtmlUtils.htmlEscape(userInput));\n" +
        "// Or: Encode.forHtml(userInput)"
    );

    private final TaintTracker taintTracker = new TaintTracker();

    @Override public String id() { return "CX-XSS-001"; }
    @Override public String name() { return "Reflected_XSS_All_Clients"; }
    @Override public int cweId() { return 79; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // Pattern A: response.getWriter().print(tainted) / response.getOutputStream().write(tainted)
        if (RESPONSE_WRITE_METHODS.contains(call.getNameAsString())) {
            checkResponseWrite(call, ctx);
        }

        // Pattern B: model.addAttribute(key, tainted)
        if (call.getNameAsString().equals("addAttribute")) {
            checkModelAttribute(call, ctx);
        }
    }

    private void checkResponseWrite(MethodCallExpr call, RuleContext ctx) {
        if (call.getScope().isEmpty()) return;
        String scopeStr = call.getScope().get().toString();

        // Check if scope involves getWriter() or getOutputStream()
        boolean isResponseWrite = scopeStr.contains("getWriter") || scopeStr.contains("getOutputStream")
            || scopeStr.contains("response");
        if (!isResponseWrite) return;

        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);

        // Skip string literals
        if (arg instanceof StringLiteralExpr) return;

        // Check if sanitized
        if (taintTracker.isSanitized(arg, XSS_SANITIZERS)) return;

        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(arg, tainted)) {
            ctx.report(this, call,
                "Potential XSS: unencoded user input written to HTTP response via " +
                call.getNameAsString() + "().",
                FIX);
        }
    }

    private void checkModelAttribute(MethodCallExpr call, RuleContext ctx) {
        if (call.getScope().isEmpty()) return;
        String scopeStr = call.getScope().get().toString();
        if (!scopeStr.contains("model") && !scopeStr.contains("Model")) return;

        if (call.getArguments().size() < 2) return;
        Expression value = call.getArgument(1);

        if (value instanceof StringLiteralExpr) return;
        if (taintTracker.isSanitized(value, XSS_SANITIZERS)) return;

        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(value, tainted)) {
            ctx.report(this, call,
                "Potential XSS: user input added to model without encoding. " +
                "If the template does not auto-escape, this is exploitable.",
                Severity.MEDIUM, FIX);
        }
    }
}
