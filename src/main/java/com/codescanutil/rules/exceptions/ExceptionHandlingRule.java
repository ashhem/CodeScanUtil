package com.codescanutil.rules.exceptions;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.stmt.CatchClause;
import com.github.javaparser.ast.stmt.TryStmt;

import java.util.Set;

public class ExceptionHandlingRule extends AbstractASTRule {

    private static final Set<String> CLOSEABLE_TYPES = Set.of(
        "InputStream", "OutputStream", "FileInputStream", "FileOutputStream",
        "BufferedInputStream", "BufferedOutputStream", "BufferedReader", "BufferedWriter",
        "FileReader", "FileWriter", "Reader", "Writer",
        "Connection", "Statement", "PreparedStatement", "ResultSet",
        "Socket", "ServerSocket", "DataInputStream", "DataOutputStream",
        "ObjectInputStream", "ObjectOutputStream", "PrintWriter", "PrintStream"
    );

    private static final Set<String> TOP_LEVEL_METHODS = Set.of(
        "main", "run", "doFilter", "handleError", "onError"
    );

    private static final Set<String> TOP_LEVEL_ANNOTATIONS = Set.of(
        "ExceptionHandler", "ControllerAdvice", "RestControllerAdvice"
    );

    private static final SecureAlternative EMPTY_CATCH_FIX = new SecureAlternative(
        "Log exceptions at minimum. Empty catch blocks silently swallow errors and make debugging impossible.",
        "catch (Exception e) {\n    // empty\n}",
        "catch (IOException e) {\n    logger.error(\"Operation failed\", e);\n}"
    );

    private static final SecureAlternative BROAD_CATCH_FIX = new SecureAlternative(
        "Catch specific exception types instead of generic Exception/Throwable.",
        "catch (Exception e) {\n    handleError(e);\n}",
        "catch (IOException | SQLException e) {\n    logger.error(\"Specific error\", e);\n}"
    );

    private static final SecureAlternative PRINT_STACK_FIX = new SecureAlternative(
        "Use a logger instead of printStackTrace(). Stack traces on stderr can leak sensitive information.",
        "e.printStackTrace();",
        "logger.error(\"Error occurred\", e);"
    );

    private static final SecureAlternative ERROR_LEAK_FIX = new SecureAlternative(
        "Return a generic error message to users. Log the full error details server-side.",
        "response.getWriter().print(e.getMessage());",
        "logger.error(\"Request failed\", e);\n" +
        "response.sendError(500, \"An internal error occurred\");"
    );

    private static final SecureAlternative RESOURCE_FIX = new SecureAlternative(
        "Use try-with-resources to ensure proper resource cleanup.",
        "InputStream is = new FileInputStream(file);\n" +
        "// ... use is\n" +
        "is.close(); // may not execute if exception thrown",
        "try (InputStream is = new FileInputStream(file)) {\n" +
        "    // ... use is\n" +
        "} // automatically closed"
    );

    @Override public String id() { return "CX-EXCEPT-001"; }
    @Override public String name() { return "Improper_Exception_Handling"; }
    @Override public int cweId() { return 755; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(CatchClause catchClause, RuleContext ctx) {
        super.visit(catchClause, ctx);

        // Empty catch blocks
        if (catchClause.getBody().getStatements().isEmpty()) {
            ctx.report(this, catchClause,
                "Empty catch block swallows " + catchClause.getParameter().getTypeAsString() +
                " exception silently.",
                EMPTY_CATCH_FIX);
            return;
        }

        // Overly broad catch (Exception/Throwable)
        String exceptionType = catchClause.getParameter().getTypeAsString();
        if (exceptionType.equals("Exception") || exceptionType.equals("Throwable")) {
            if (!isTopLevelHandler(catchClause, ctx)) {
                ctx.report(this, catchClause,
                    "Overly broad catch(" + exceptionType + "). Catch specific exception types instead.",
                    Severity.LOW, BROAD_CATCH_FIX);
            }
        }
    }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // e.printStackTrace()
        if (call.getNameAsString().equals("printStackTrace")) {
            if (!ctx.isTestFile()) {
                ctx.report(this, call,
                    "printStackTrace() used in production code. Use a proper logger instead.",
                    PRINT_STACK_FIX);
            }
        }

        // Error detail leakage: response.getWriter().print(e.getMessage())
        if (isResponseWriteWithErrorDetails(call, ctx)) {
            ctx.report(this, call,
                "Error details (exception message/stack trace) may be exposed to user via HTTP response.",
                Severity.MEDIUM, ERROR_LEAK_FIX);
        }
    }

    @Override
    public void visit(TryStmt tryStmt, RuleContext ctx) {
        super.visit(tryStmt, ctx);

        // Check for resources that should use try-with-resources
        // Only flag try statements that are NOT already try-with-resources
        if (!tryStmt.getResources().isEmpty()) return; // Already using try-with-resources

        // Look for closeable resource creation in the try body that's not in the resources list
        tryStmt.getTryBlock().findAll(ObjectCreationExpr.class).forEach(creation -> {
            if (CLOSEABLE_TYPES.contains(creation.getTypeAsString())) {
                // Check if there's a close() call in a finally block
                if (tryStmt.getFinallyBlock().isEmpty() ||
                    !tryStmt.getFinallyBlock().get().toString().contains("close")) {
                    ctx.report(this, creation,
                        creation.getTypeAsString() + " created without try-with-resources. " +
                        "Resource may not be properly closed if an exception occurs.",
                        Severity.LOW, RESOURCE_FIX);
                }
            }
        });
    }

    private boolean isTopLevelHandler(CatchClause catchClause, RuleContext ctx) {
        var enclosing = ASTHelpers.getEnclosingMethod(catchClause);
        if (enclosing.isEmpty()) return false;

        MethodDeclaration method = enclosing.get();
        String methodName = method.getNameAsString();

        // Check method name
        if (TOP_LEVEL_METHODS.contains(methodName)) return true;

        // Check method annotations
        for (String ann : TOP_LEVEL_ANNOTATIONS) {
            if (ASTHelpers.hasAnnotation(method, ann)) return true;
        }

        // Check class annotations
        return ctx.hasClassAnnotation("ControllerAdvice", "RestControllerAdvice");
    }

    private boolean isResponseWriteWithErrorDetails(MethodCallExpr call, RuleContext ctx) {
        // Check: response.getWriter().print(e.getMessage()) or similar
        if (!Set.of("print", "println", "write").contains(call.getNameAsString())) return false;
        if (call.getArguments().isEmpty()) return false;

        // Check if scope involves response/writer
        String scopeStr = call.getScope().map(Object::toString).orElse("");
        if (!scopeStr.contains("getWriter") && !scopeStr.contains("response") &&
            !scopeStr.contains("writer") && !scopeStr.contains("output")) return false;

        // Check if argument contains error details
        String argStr = call.getArgument(0).toString();
        return argStr.contains("getMessage") || argStr.contains("getStackTrace") ||
               argStr.contains("toString") && argStr.contains("exception") ||
               argStr.contains("printStackTrace");
    }
}
