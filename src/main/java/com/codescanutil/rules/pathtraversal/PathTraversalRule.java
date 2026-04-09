package com.codescanutil.rules.pathtraversal;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.codescanutil.util.TaintTracker;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class PathTraversalRule extends AbstractASTRule {

    private static final Set<String> DANGEROUS_FILE_TYPES = Set.of(
        "File", "FileInputStream", "FileOutputStream",
        "FileReader", "FileWriter", "RandomAccessFile"
    );

    private static final Set<String> PATH_METHODS = Set.of(
        "get", "of"
    );

    private static final Set<String> FILES_METHODS = Set.of(
        "readAllBytes", "readAllLines", "readString", "read",
        "write", "newInputStream", "newOutputStream",
        "newBufferedReader", "newBufferedWriter",
        "copy", "move", "delete", "createFile"
    );

    private static final Set<String> PATH_SANITIZERS = Set.of(
        "normalize", "getName", "toRealPath", "canonicalize",
        "sanitize", "validate"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Validate and canonicalize file paths. Ensure the resolved path stays within the expected base directory.",
        "File file = new File(basePath + userInput);",
        "Path basePath = Paths.get(\"/allowed/base/dir\").toRealPath();\n" +
        "Path userPath = basePath.resolve(userInput).normalize();\n" +
        "if (!userPath.startsWith(basePath)) {\n" +
        "    throw new SecurityException(\"Path traversal attempt\");\n" +
        "}"
    );

    private static final SecureAlternative ZIP_SLIP_FIX = new SecureAlternative(
        "Validate ZipEntry names to prevent Zip Slip attacks.",
        "File file = new File(destDir, entry.getName());",
        "File file = new File(destDir, entry.getName());\n" +
        "if (!file.getCanonicalPath().startsWith(destDir.getCanonicalPath())) {\n" +
        "    throw new SecurityException(\"Zip Slip detected\");\n" +
        "}"
    );

    private final TaintTracker taintTracker = new TaintTracker();

    @Override public String id() { return "CX-PATH-001"; }
    @Override public String name() { return "Absolute_Path_Traversal"; }
    @Override public int cweId() { return 23; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(ObjectCreationExpr creation, RuleContext ctx) {
        super.visit(creation, ctx);
        String typeName = creation.getTypeAsString();

        if (DANGEROUS_FILE_TYPES.contains(typeName)) {
            checkFileConstructor(creation, ctx);
        }
    }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // Paths.get() / Path.of()
        if (PATH_METHODS.contains(call.getNameAsString())) {
            if (ASTHelpers.isScopeNamed(call, "Paths", "Path")) {
                checkPathArguments(call, ctx);
            }
        }

        // Files.readAllBytes(), Files.write(), etc.
        if (FILES_METHODS.contains(call.getNameAsString())) {
            if (ASTHelpers.isScopeNamed(call, "Files")) {
                checkPathArguments(call, ctx);
            }
        }

        // Zip Slip: entry.getName() used in file constructor
        if (call.getNameAsString().equals("getName")) {
            if (ASTHelpers.isScopeNamed(call, "entry", "zipEntry", "jarEntry", "ZipEntry", "JarEntry")) {
                checkZipSlip(call, ctx);
            }
        }
    }

    private void checkFileConstructor(ObjectCreationExpr creation, RuleContext ctx) {
        if (creation.getArguments().isEmpty()) return;

        for (Expression arg : creation.getArguments()) {
            if (arg instanceof StringLiteralExpr) continue;
            if (taintTracker.isSanitized(arg, PATH_SANITIZERS)) continue;

            // Check for baseDir + userInput pattern
            if (arg instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
                if (!ASTHelpers.isAllLiteralConcat(arg)) {
                    ctx.report(this, creation,
                        "Potential path traversal: file path built via string concatenation with non-literal input.",
                        FIX);
                    return;
                }
            }

            // Check for tainted arguments
            var enclosing = ASTHelpers.getEnclosingMethod(creation);
            if (enclosing.isEmpty()) continue;

            Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
            if (taintTracker.isExpressionTainted(arg, tainted)) {
                ctx.report(this, creation,
                    "Potential path traversal: user-controlled input in " + creation.getTypeAsString() + " constructor.",
                    FIX);
                return;
            }
        }
    }

    private void checkPathArguments(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().isEmpty()) return;

        Expression firstArg = call.getArgument(0);
        if (firstArg instanceof StringLiteralExpr) return;
        if (taintTracker.isSanitized(firstArg, PATH_SANITIZERS)) return;

        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(firstArg, tainted)) {
            ctx.report(this, call,
                "Potential path traversal: user-controlled input in " + call.getScope().map(Object::toString).orElse("") +
                "." + call.getNameAsString() + "().",
                FIX);
        }
    }

    private void checkZipSlip(MethodCallExpr call, RuleContext ctx) {
        // Check if getName() result flows to a File constructor (heuristic: flag any usage in file context)
        var parent = call.getParentNode().orElse(null);
        if (parent instanceof ObjectCreationExpr creation) {
            if (DANGEROUS_FILE_TYPES.contains(creation.getTypeAsString())) {
                ctx.report(this, call,
                    "Potential Zip Slip: ZipEntry.getName() used directly in file path without validation.",
                    ZIP_SLIP_FIX);
            }
        }
    }
}
