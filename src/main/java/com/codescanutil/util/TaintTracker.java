package com.codescanutil.util;

import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;

import java.util.HashSet;
import java.util.Set;

public class TaintTracker {

    private static final Set<String> TAINT_SOURCE_TYPES = Set.of(
        "HttpServletRequest", "ServletRequest",
        "MultipartFile", "MultipartHttpServletRequest"
    );

    private static final Set<String> TAINT_SOURCE_ANNOTATIONS = Set.of(
        "RequestParam", "PathVariable", "RequestBody",
        "RequestHeader", "CookieValue", "MatrixVariable",
        "RequestPart"
    );

    private static final Set<String> TAINT_SOURCE_METHODS = Set.of(
        "getParameter", "getHeader", "getCookies", "getQueryString",
        "getPathInfo", "getRequestURI", "getRequestURL",
        "getInputStream", "getReader", "getParameterValues",
        "getParameterMap", "getOriginalFilename"
    );

    private static final Set<String> CONTROLLER_ANNOTATIONS = Set.of(
        "Controller", "RestController"
    );

    public Set<String> getTaintedVariables(MethodDeclaration method, Set<String> classAnnotations) {
        Set<String> tainted = new HashSet<>();

        // Step 1: Identify taint sources from parameters
        for (Parameter param : method.getParameters()) {
            // Params with taint source annotations
            for (var ann : param.getAnnotations()) {
                if (TAINT_SOURCE_ANNOTATIONS.contains(ann.getNameAsString())) {
                    tainted.add(param.getNameAsString());
                    break;
                }
            }
            // Params of taint source types
            String typeName = param.getTypeAsString();
            for (String sourceType : TAINT_SOURCE_TYPES) {
                if (typeName.contains(sourceType)) {
                    tainted.add(param.getNameAsString());
                    break;
                }
            }
        }

        // In controller classes, all params are potentially user-controlled
        if (classAnnotations != null) {
            for (String ann : CONTROLLER_ANNOTATIONS) {
                if (classAnnotations.contains(ann)) {
                    method.getParameters().forEach(p -> tainted.add(p.getNameAsString()));
                    break;
                }
            }
        }

        // Step 2: Propagate taint through assignments (3 passes for transitive taint)
        for (int i = 0; i < 3; i++) {
            propagateTaint(method, tainted);
        }

        return tainted;
    }

    private void propagateTaint(MethodDeclaration method, Set<String> tainted) {
        method.accept(new VoidVisitorAdapter<Void>() {
            @Override
            public void visit(VariableDeclarationExpr vde, Void arg) {
                super.visit(vde, arg);
                vde.getVariables().forEach(v -> {
                    if (v.getInitializer().isPresent()) {
                        Expression init = v.getInitializer().get();
                        if (isExpressionTainted(init, tainted)) {
                            tainted.add(v.getNameAsString());
                        }
                    }
                });
            }

            @Override
            public void visit(AssignExpr ae, Void arg) {
                super.visit(ae, arg);
                if (ae.getTarget() instanceof NameExpr name) {
                    if (isExpressionTainted(ae.getValue(), tainted)) {
                        tainted.add(name.getNameAsString());
                    }
                }
            }
        }, null);
    }

    public boolean isExpressionTainted(Expression expr, Set<String> taintedVars) {
        if (expr == null) return false;

        // Direct tainted variable reference
        if (expr instanceof NameExpr name) {
            return taintedVars.contains(name.getNameAsString());
        }

        // String concatenation with tainted operand
        if (expr instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
            return isExpressionTainted(binary.getLeft(), taintedVars)
                || isExpressionTainted(binary.getRight(), taintedVars);
        }

        // Method calls that are taint sources
        if (expr instanceof MethodCallExpr call) {
            // Direct taint source methods (request.getParameter(), etc.)
            if (TAINT_SOURCE_METHODS.contains(call.getNameAsString())) {
                return true;
            }

            // Call on tainted scope
            if (call.getScope().isPresent() && isExpressionTainted(call.getScope().get(), taintedVars)) {
                return true;
            }

            // String.format / concat with tainted args
            if (call.getNameAsString().equals("format") || call.getNameAsString().equals("concat")) {
                return call.getArguments().stream().anyMatch(a -> isExpressionTainted(a, taintedVars));
            }

            // StringBuilder.append(tainted).toString()
            if (call.getNameAsString().equals("toString") && call.getScope().isPresent()) {
                return isExpressionTainted(call.getScope().get(), taintedVars);
            }
            if (call.getNameAsString().equals("append") && !call.getArguments().isEmpty()) {
                return isExpressionTainted(call.getArgument(0), taintedVars);
            }
        }

        // Enclosed expression
        if (expr instanceof EnclosedExpr enclosed) {
            return isExpressionTainted(enclosed.getInner(), taintedVars);
        }

        // Cast expression
        if (expr instanceof CastExpr cast) {
            return isExpressionTainted(cast.getExpression(), taintedVars);
        }

        return false;
    }

    public boolean isSanitized(Expression expr, Set<String> sanitizerPatterns) {
        if (expr instanceof MethodCallExpr call) {
            String name = call.getNameAsString().toLowerCase();
            for (String pattern : sanitizerPatterns) {
                if (name.contains(pattern.toLowerCase())) return true;
            }
            // Check if the scope chain contains a sanitizer
            if (call.getScope().isPresent()) {
                return isSanitized(call.getScope().get(), sanitizerPatterns);
            }
        }
        return false;
    }
}
