package com.codescanutil.rules.loginjection;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.codescanutil.util.TaintTracker;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class LogInjectionRule extends AbstractASTRule {

    private static final Set<String> LOG_METHODS = Set.of(
        "trace", "debug", "info", "warn", "error", "fatal", "log"
    );

    private static final Set<String> LOGGER_NAMES = Set.of(
        "log", "LOG", "logger", "LOGGER", "Logger"
    );

    private static final Set<String> CRLF_SANITIZERS = Set.of(
        "replace", "replaceAll", "strip", "sanitize", "clean",
        "forLogMessage", "encode"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Sanitize CRLF characters before logging user input to prevent log forging attacks.",
        "logger.info(\"User action: \" + userInput);",
        "String safe = userInput.replaceAll(\"[\\\\r\\\\n\\\\t]\", \"_\");\n" +
        "logger.info(\"User action: {}\", safe);"
    );

    private final TaintTracker taintTracker = new TaintTracker();

    @Override public String id() { return "CX-LOG-001"; }
    @Override public String name() { return "Log_Forging"; }
    @Override public int cweId() { return 117; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        if (!LOG_METHODS.contains(call.getNameAsString())) return;
        if (!isLoggerScope(call)) return;
        if (call.getArguments().isEmpty()) return;

        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());

        for (Expression arg : call.getArguments()) {
            if (arg instanceof StringLiteralExpr) continue;

            if (taintTracker.isSanitized(arg, CRLF_SANITIZERS)) continue;

            if (taintTracker.isExpressionTainted(arg, tainted)) {
                ctx.report(this, call,
                    "Potential log injection: user-controlled input in log statement without CRLF sanitization.",
                    FIX);
                return;
            }

            // String concatenation in log message
            if (arg instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
                if (containsTaintedOperand(binary, tainted)) {
                    ctx.report(this, call,
                        "Potential log injection: string concatenation with user input in log message. " +
                        "Use parameterized logging and sanitize CRLF characters.",
                        FIX);
                    return;
                }
            }
        }
    }

    private boolean isLoggerScope(MethodCallExpr call) {
        if (call.getScope().isEmpty()) return false;
        String scope = call.getScope().get().toString();
        for (String name : LOGGER_NAMES) {
            if (scope.equals(name) || scope.endsWith("." + name)) return true;
        }
        // Heuristic: scope type contains Logger or Log
        return scope.toLowerCase().contains("logger") || scope.toLowerCase().contains("log.");
    }

    private boolean containsTaintedOperand(BinaryExpr binary, Set<String> tainted) {
        return taintTracker.isExpressionTainted(binary.getLeft(), tainted)
            || taintTracker.isExpressionTainted(binary.getRight(), tainted);
    }
}
