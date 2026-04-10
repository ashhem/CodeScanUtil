package com.codescanutil.util;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.BodyDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.nodeTypes.NodeWithAnnotations;
import com.github.javaparser.ast.stmt.DoStmt;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.ForStmt;
import com.github.javaparser.ast.stmt.WhileStmt;

import java.util.Optional;
import java.util.Set;

public final class ASTHelpers {

    private ASTHelpers() {}

    private static final Set<String> STRING_CONCAT_METHODS = Set.of("concat", "format");

    public static boolean isStringConcatenation(Expression expr) {
        if (expr instanceof BinaryExpr binary) {
            return binary.getOperator() == BinaryExpr.Operator.PLUS;
        }
        if (expr instanceof MethodCallExpr call) {
            return STRING_CONCAT_METHODS.contains(call.getNameAsString());
        }
        return false;
    }

    public static boolean isStringLiteral(Expression expr) {
        return expr instanceof StringLiteralExpr;
    }

    public static boolean isAllLiteralConcat(Expression expr) {
        if (expr instanceof StringLiteralExpr) return true;
        if (expr instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
            return isAllLiteralConcat(binary.getLeft()) && isAllLiteralConcat(binary.getRight());
        }
        return false;
    }

    public static boolean containsNonLiteral(Expression expr) {
        return !isAllLiteralConcat(expr);
    }

    public static Optional<String> getStringLiteralValue(Expression expr) {
        if (expr instanceof StringLiteralExpr str) {
            return Optional.of(str.getValue());
        }
        return Optional.empty();
    }

    public static Optional<MethodDeclaration> getEnclosingMethod(Node node) {
        Node current = node;
        while (current != null) {
            if (current instanceof MethodDeclaration md) {
                return Optional.of(md);
            }
            current = current.getParentNode().orElse(null);
        }
        return Optional.empty();
    }

    public static boolean hasAnnotation(NodeWithAnnotations<?> decl, String... names) {
        for (AnnotationExpr ann : decl.getAnnotations()) {
            String annName = ann.getNameAsString();
            for (String name : names) {
                if (annName.equals(name)) return true;
            }
        }
        return false;
    }

    public static boolean isScopeNamed(MethodCallExpr call, String... typeNames) {
        if (call.getScope().isEmpty()) return false;
        Expression scope = call.getScope().get();
        String scopeStr = scope.toString();
        for (String name : typeNames) {
            if (scopeStr.contains(name)) return true;
        }
        return false;
    }

    public static boolean isMethodCallNamed(MethodCallExpr call, String... methodNames) {
        String name = call.getNameAsString();
        for (String mn : methodNames) {
            if (name.equals(mn)) return true;
        }
        return false;
    }

    public static boolean isNameExprOrFieldAccess(Expression expr) {
        return expr instanceof NameExpr || expr instanceof FieldAccessExpr;
    }

    public static boolean isInsideRemediationExample(Node node) {
        Node current = node.getParentNode().orElse(null);
        while (current != null) {
            if (current instanceof ObjectCreationExpr creation) {
                String type = creation.getTypeAsString();
                if (type.equals("SecureAlternative") || type.contains("Alternative")
                    || type.contains("Remediation") || type.contains("Fix")) {
                    return true;
                }
            }
            current = current.getParentNode().orElse(null);
        }
        return false;
    }

    public static boolean isInsideLoop(Node node) {
        Node current = node.getParentNode().orElse(null);
        while (current != null) {
            if (current instanceof ForStmt || current instanceof ForEachStmt
                || current instanceof WhileStmt || current instanceof DoStmt) {
                return true;
            }
            if (current instanceof MethodDeclaration) {
                return false;
            }
            current = current.getParentNode().orElse(null);
        }
        return false;
    }

    public static boolean isInsideConstantDefinition(Node node) {
        Node current = node.getParentNode().orElse(null);
        while (current != null) {
            // Set.of(), List.of(), Map.of() — configuration constants
            if (current instanceof MethodCallExpr call) {
                String name = call.getNameAsString();
                if (name.equals("of") || name.equals("compile") || name.equals("asList")
                    || name.equals("singleton") || name.equals("singletonList")) {
                    return true;
                }
            }
            current = current.getParentNode().orElse(null);
        }
        return false;
    }
}
