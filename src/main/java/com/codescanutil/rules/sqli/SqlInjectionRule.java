package com.codescanutil.rules.sqli;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;

import java.util.*;

public class SqlInjectionRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-SQL-001";
    private static final String RULE_NAME = "SQL_Injection";
    private static final int CWE_ID = 89;

    private static final Set<String> JDBC_SINK_METHODS = Set.of(
        "executeQuery", "executeUpdate", "execute", "addBatch"
    );

    private static final Set<String> JPA_SINK_METHODS = Set.of(
        "createQuery", "createNativeQuery", "createSQLQuery"
    );

    private static final Set<String> SPRING_JDBC_SINK_METHODS = Set.of(
        "query", "queryForObject", "queryForList", "queryForMap",
        "queryForRowSet", "update", "batchUpdate", "execute"
    );

    private static final Set<String> SAFE_SCOPE_INDICATORS = Set.of(
        "PreparedStatement", "preparedStatement", "ps", "pstmt", "prepStmt"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Use parameterized queries to prevent SQL injection. For JDBC use PreparedStatement with ? placeholders. " +
        "For JPA/Hibernate use named parameters (:param). For Spring JdbcTemplate use ? placeholders.",
        "String query = \"SELECT * FROM users WHERE name = '\" + userName + \"'\";\n" +
        "ResultSet rs = stmt.executeQuery(query);",
        "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n" +
        "ps.setString(1, userName);\n" +
        "ResultSet rs = ps.executeQuery();"
    );

    private static final SecureAlternative MYBATIS_FIX = new SecureAlternative(
        "In MyBatis, use #{param} (parameterized) instead of ${param} (string substitution) " +
        "to prevent SQL injection.",
        "@Select(\"SELECT * FROM users WHERE name = '${name}'\")",
        "@Select(\"SELECT * FROM users WHERE name = #{name}\")"
    );

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);
        String methodName = call.getNameAsString();

        // Check JDBC Statement sinks
        if (JDBC_SINK_METHODS.contains(methodName)) {
            checkJdbcSink(call, ctx);
        }

        // Check JPA/Hibernate sinks
        if (JPA_SINK_METHODS.contains(methodName)) {
            checkJpaSink(call, ctx);
        }

        // Check Spring JdbcTemplate sinks
        if (SPRING_JDBC_SINK_METHODS.contains(methodName)) {
            checkSpringJdbcSink(call, ctx);
        }
    }

    @Override
    public void visit(SingleMemberAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);
        checkMyBatisAnnotation(ann, ctx);
    }

    @Override
    public void visit(NormalAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);
        checkMyBatisAnnotation(ann, ctx);
    }

    private void checkJdbcSink(MethodCallExpr call, RuleContext ctx) {
        // Skip if scope indicates PreparedStatement
        if (call.getScope().isPresent()) {
            String scopeStr = call.getScope().get().toString();
            for (String safe : SAFE_SCOPE_INDICATORS) {
                if (scopeStr.contains(safe)) return;
            }
        }

        // For executeQuery/executeUpdate/execute with no args — that's PreparedStatement.executeQuery()
        if (call.getArguments().isEmpty()) return;

        Expression arg = call.getArgument(0);
        if (isSqlInjectionRisk(arg, ctx)) {
            ctx.report(this, call,
                "String concatenation in SQL query passed to " + call.getNameAsString() + "(). " +
                "This may allow SQL injection attacks.",
                FIX);
        }
    }

    private void checkJpaSink(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);
        if (isSqlInjectionRisk(arg, ctx)) {
            ctx.report(this, call,
                "String concatenation in query passed to " + call.getNameAsString() + "(). " +
                "Use named parameters (:param) or the Criteria API instead.",
                FIX);
        }
    }

    private void checkSpringJdbcSink(MethodCallExpr call, RuleContext ctx) {
        // Only flag if scope looks like JdbcTemplate
        if (call.getScope().isEmpty()) return;
        String scope = call.getScope().get().toString();
        if (!scope.contains("jdbcTemplate") && !scope.contains("JdbcTemplate")
            && !scope.contains("template") && !scope.contains("jdbc")) return;

        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);
        if (isSqlInjectionRisk(arg, ctx)) {
            ctx.report(this, call,
                "String concatenation in SQL query passed to JdbcTemplate." + call.getNameAsString() + "(). " +
                "Use ? placeholders with parameter arguments.",
                FIX);
        }
    }

    private void checkMyBatisAnnotation(AnnotationExpr ann, RuleContext ctx) {
        String annName = ann.getNameAsString();
        if (!Set.of("Select", "Update", "Insert", "Delete").contains(annName)) return;

        String value = null;
        if (ann instanceof SingleMemberAnnotationExpr single) {
            value = single.getMemberValue().toString();
        } else if (ann instanceof NormalAnnotationExpr normal) {
            for (var pair : normal.getPairs()) {
                if (pair.getNameAsString().equals("value")) {
                    value = pair.getValue().toString();
                    break;
                }
            }
        }

        if (value != null && value.contains("${")) {
            ctx.report(this, ann,
                "MyBatis annotation uses ${} (string substitution) which is vulnerable to SQL injection. " +
                "Use #{} (parameterized) instead.",
                MYBATIS_FIX);
        }
    }

    private boolean isSqlInjectionRisk(Expression arg, RuleContext ctx) {
        // Direct string concatenation
        if (arg instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
            return !ASTHelpers.isAllLiteralConcat(arg);
        }

        // String.format call
        if (arg instanceof MethodCallExpr call && call.getNameAsString().equals("format")) {
            if (call.getArguments().size() > 1) return true;
        }

        // Variable reference — trace back to see if it was built via concatenation
        if (arg instanceof NameExpr nameExpr) {
            return isVariableBuiltViaConcatenation(nameExpr.getNameAsString(), arg);
        }

        return false;
    }

    private boolean isVariableBuiltViaConcatenation(String varName, com.github.javaparser.ast.Node node) {
        Optional<MethodDeclaration> enclosing = ASTHelpers.getEnclosingMethod(node);
        if (enclosing.isEmpty()) return false;

        // Search the method body for assignments to this variable
        List<Boolean> found = new ArrayList<>();
        enclosing.get().accept(new VoidVisitorAdapter<Void>() {
            @Override
            public void visit(VariableDeclarationExpr vde, Void arg) {
                super.visit(vde, arg);
                vde.getVariables().forEach(v -> {
                    if (v.getNameAsString().equals(varName) && v.getInitializer().isPresent()) {
                        Expression init = v.getInitializer().get();
                        if (init instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
                            if (!ASTHelpers.isAllLiteralConcat(init)) {
                                found.add(true);
                            }
                        }
                        if (init instanceof MethodCallExpr call) {
                            if (call.getNameAsString().equals("format") || call.getNameAsString().equals("concat")) {
                                found.add(true);
                            }
                            // StringBuilder.toString()
                            if (call.getNameAsString().equals("toString")) {
                                found.add(true);
                            }
                        }
                    }
                });
            }

            @Override
            public void visit(AssignExpr ae, Void arg) {
                super.visit(ae, arg);
                if (ae.getTarget().toString().equals(varName)) {
                    Expression val = ae.getValue();
                    if (val instanceof BinaryExpr binary && binary.getOperator() == BinaryExpr.Operator.PLUS) {
                        if (!ASTHelpers.isAllLiteralConcat(val)) {
                            found.add(true);
                        }
                    }
                }
            }
        }, null);

        return !found.isEmpty();
    }
}
