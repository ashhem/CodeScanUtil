package com.codescanutil.rules.openredirect;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.codescanutil.util.TaintTracker;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.ReturnStmt;

import java.util.Set;

public class OpenRedirectRule extends AbstractASTRule {

    private static final Set<String> URL_VALIDATORS = Set.of(
        "validate", "isAllowed", "isSafe", "isRelative",
        "startsWith", "contains"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Validate redirect targets against an allowlist of permitted URLs or domains. " +
        "Ensure redirect URLs are relative (start with / and not //).",
        "response.sendRedirect(request.getParameter(\"url\"));",
        "String url = request.getParameter(\"url\");\n" +
        "if (url != null && url.startsWith(\"/\") && !url.startsWith(\"//\")) {\n" +
        "    response.sendRedirect(url);\n" +
        "} else {\n" +
        "    response.sendRedirect(\"/default\");\n" +
        "}"
    );

    private final TaintTracker taintTracker = new TaintTracker();

    @Override public String id() { return "CX-REDIR-001"; }
    @Override public String name() { return "Open_Redirect"; }
    @Override public int cweId() { return 601; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // response.sendRedirect(tainted)
        if (call.getNameAsString().equals("sendRedirect")) {
            checkSendRedirect(call, ctx);
        }

        // response.setHeader("Location", tainted)
        if (call.getNameAsString().equals("setHeader") || call.getNameAsString().equals("addHeader")) {
            checkLocationHeader(call, ctx);
        }
    }

    @Override
    public void visit(ReturnStmt ret, RuleContext ctx) {
        super.visit(ret, ctx);

        if (ret.getExpression().isEmpty()) return;
        Expression expr = ret.getExpression().get();

        // Spring: return "redirect:" + tainted
        if (expr instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
            checkSpringRedirectReturn(binary, ret, ctx);
        }

        // Spring: return new RedirectView(tainted)
        if (expr instanceof ObjectCreationExpr creation) {
            if (creation.getTypeAsString().contains("RedirectView")) {
                checkRedirectView(creation, ctx);
            }
        }
    }

    private void checkSendRedirect(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);

        if (arg instanceof StringLiteralExpr) return;
        if (taintTracker.isSanitized(arg, URL_VALIDATORS)) return;

        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(arg, tainted)) {
            ctx.report(this, call,
                "Potential open redirect: user-controlled URL in sendRedirect().",
                FIX);
        }
    }

    private void checkLocationHeader(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().size() < 2) return;
        Expression headerName = call.getArgument(0);
        Expression headerValue = call.getArgument(1);

        // Check if setting Location header
        if (headerName instanceof StringLiteralExpr str && str.getValue().equalsIgnoreCase("Location")) {
            if (headerValue instanceof StringLiteralExpr) return;

            var enclosing = ASTHelpers.getEnclosingMethod(call);
            if (enclosing.isEmpty()) return;

            Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
            if (taintTracker.isExpressionTainted(headerValue, tainted)) {
                ctx.report(this, call,
                    "Potential open redirect: user-controlled URL in Location header.",
                    FIX);
            }
        }
    }

    private void checkSpringRedirectReturn(BinaryExpr binary, ReturnStmt ret, RuleContext ctx) {
        // Check if one side is "redirect:" literal
        boolean hasRedirectPrefix = false;
        if (binary.getLeft() instanceof StringLiteralExpr str && str.getValue().startsWith("redirect:")) {
            hasRedirectPrefix = true;
        }
        if (!hasRedirectPrefix) return;

        Expression otherSide = binary.getRight();
        if (otherSide instanceof StringLiteralExpr) return;

        var enclosing = ASTHelpers.getEnclosingMethod(ret);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(otherSide, tainted)) {
            ctx.report(this, ret,
                "Potential open redirect: user-controlled URL in Spring redirect return value.",
                FIX);
        }
    }

    private void checkRedirectView(ObjectCreationExpr creation, RuleContext ctx) {
        if (creation.getArguments().isEmpty()) return;
        Expression arg = creation.getArgument(0);

        if (arg instanceof StringLiteralExpr) return;

        var enclosing = ASTHelpers.getEnclosingMethod(creation);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(arg, tainted)) {
            ctx.report(this, creation,
                "Potential open redirect: user-controlled URL in RedirectView constructor.",
                FIX);
        }
    }
}
