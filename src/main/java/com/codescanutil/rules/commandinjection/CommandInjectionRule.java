package com.codescanutil.rules.commandinjection;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.codescanutil.util.TaintTracker;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class CommandInjectionRule extends AbstractASTRule {

    private static final SecureAlternative FIX = new SecureAlternative(
        "Avoid executing OS commands with user input. Use ProcessBuilder with an explicit argument array " +
        "and validate input against an allowlist. Never use shell interpreters (bash -c, cmd /c) with dynamic input.",
        "Runtime.getRuntime().exec(\"cmd /c \" + userInput);",
        "ProcessBuilder pb = new ProcessBuilder(\"program\", \"--flag\", sanitizedArg);\n" +
        "// Validate sanitizedArg against an allowlist before use"
    );

    private static final SecureAlternative SCRIPT_FIX = new SecureAlternative(
        "Never evaluate user-controlled code in a script engine. If dynamic evaluation is required, " +
        "use a sandboxed environment with strict input validation.",
        "scriptEngine.eval(userInput);",
        "// Validate against a strict allowlist of permitted expressions\n" +
        "if (ALLOWED_EXPRESSIONS.contains(userInput)) {\n" +
        "    scriptEngine.eval(userInput);\n" +
        "}"
    );

    private final TaintTracker taintTracker = new TaintTracker();

    @Override public String id() { return "CX-CMD-001"; }
    @Override public String name() { return "Command_Injection"; }
    @Override public int cweId() { return 78; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // Runtime.getRuntime().exec(...)
        if (call.getNameAsString().equals("exec")) {
            checkRuntimeExec(call, ctx);
        }

        // ProcessBuilder.command(...)
        if (call.getNameAsString().equals("command")) {
            checkProcessBuilderCommand(call, ctx);
        }

        // ScriptEngine.eval(...)
        if (call.getNameAsString().equals("eval")) {
            checkScriptEval(call, ctx);
        }
    }

    @Override
    public void visit(ObjectCreationExpr creation, RuleContext ctx) {
        super.visit(creation, ctx);

        // new ProcessBuilder(args...)
        if (creation.getTypeAsString().equals("ProcessBuilder")) {
            checkProcessBuilderConstructor(creation, ctx);
        }
    }

    private void checkRuntimeExec(MethodCallExpr call, RuleContext ctx) {
        String scopeStr = call.getScope().map(Object::toString).orElse("");
        if (!scopeStr.contains("Runtime") && !scopeStr.contains("runtime") && !scopeStr.contains("getRuntime")) return;

        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);

        // String concatenation — definite flag
        if (arg instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
            if (!ASTHelpers.isAllLiteralConcat(arg)) {
                ctx.report(this, call,
                    "Command injection: string concatenation in Runtime.exec() argument. " +
                    "User input may be injected into OS command.",
                    FIX);
                return;
            }
        }

        // Tainted variable
        if (isArgTainted(arg, call, ctx)) {
            ctx.report(this, call,
                "Potential command injection: user-controlled input passed to Runtime.exec().",
                FIX);
        }
    }

    private void checkProcessBuilderConstructor(ObjectCreationExpr creation, RuleContext ctx) {
        for (Expression arg : creation.getArguments()) {
            if (arg instanceof StringLiteralExpr) continue;

            // String concatenation in constructor arg
            if (arg instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
                if (!ASTHelpers.isAllLiteralConcat(arg)) {
                    ctx.report(this, creation,
                        "Potential command injection: non-literal argument in ProcessBuilder constructor.",
                        FIX);
                    return;
                }
            }

            if (isArgTainted(arg, creation, ctx)) {
                ctx.report(this, creation,
                    "Potential command injection: user-controlled input in ProcessBuilder constructor.",
                    FIX);
                return;
            }
        }
    }

    private void checkProcessBuilderCommand(MethodCallExpr call, RuleContext ctx) {
        for (Expression arg : call.getArguments()) {
            if (arg instanceof StringLiteralExpr) continue;

            if (isArgTainted(arg, call, ctx)) {
                ctx.report(this, call,
                    "Potential command injection: user-controlled input in ProcessBuilder.command().",
                    FIX);
                return;
            }
        }
    }

    private void checkScriptEval(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);

        if (arg instanceof StringLiteralExpr) return;

        if (isArgTainted(arg, call, ctx)) {
            ctx.report(this, call,
                "Potential code injection: user-controlled input in ScriptEngine.eval().",
                SCRIPT_FIX);
        }
    }

    private boolean isArgTainted(Expression arg, com.github.javaparser.ast.Node node, RuleContext ctx) {
        var enclosing = ASTHelpers.getEnclosingMethod(node);
        if (enclosing.isEmpty()) return false;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        return taintTracker.isExpressionTainted(arg, tainted);
    }
}
