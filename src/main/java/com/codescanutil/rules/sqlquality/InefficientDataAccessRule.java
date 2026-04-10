package com.codescanutil.rules.sqlquality;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class InefficientDataAccessRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-SQLQ-002";
    private static final String RULE_NAME = "Inefficient_Data_Access";
    private static final int CWE_ID = 1073;

    private static final Set<String> QUERY_METHODS = Set.of(
        "executeQuery", "executeUpdate", "execute",
        "createQuery", "createNativeQuery", "createSQLQuery",
        "queryForObject", "queryForList"
    );

    private static final Set<String> DB_SCOPE_INDICATORS = Set.of(
        "stmt", "statement", "ps", "pstmt", "preparedStatement",
        "em", "entityManager", "session", "hibernateSession",
        "jdbcTemplate", "template", "jdbc", "dao", "repository",
        "conn", "connection", "db", "database"
    );

    private static final Set<String> FIND_METHODS_PREFIXES = Set.of(
        "findBy", "findAll", "getBy", "getAll", "loadBy", "loadAll",
        "fetchBy", "fetchAll", "readBy", "readAll"
    );

    private static final Set<String> COLLECTION_TYPES = Set.of(
        "List", "Set", "Collection", "Iterable"
    );

    private static final SecureAlternative N_PLUS_1_FIX = new SecureAlternative(
        "Query inside a loop causes N+1 problem — one query per iteration instead of a single batch query. " +
        "This can cause thousands of database round-trips.",
        "for (Long id : ids) {\n" +
        "    User user = userDao.findById(id); // N queries!\n" +
        "}",
        "List<User> users = userDao.findAllById(ids); // 1 query\n" +
        "// Or use: SELECT * FROM users WHERE id IN (:ids)"
    );

    private static final SecureAlternative FIND_ALL_FILTER_FIX = new SecureAlternative(
        "Fetching all records then filtering in Java wastes database bandwidth and memory. " +
        "Move the filter condition to the SQL WHERE clause.",
        "userRepository.findAll().stream()\n" +
        "    .filter(u -> u.isActive())\n" +
        "    .collect(toList());",
        "userRepository.findByActiveTrue();\n" +
        "// Or: @Query(\"SELECT u FROM User u WHERE u.active = true\")"
    );

    private static final SecureAlternative EAGER_FETCH_FIX = new SecureAlternative(
        "EAGER fetch on collections loads the entire related table on every query. " +
        "Use LAZY fetch and load related data explicitly when needed.",
        "@OneToMany(fetch = FetchType.EAGER)\n" +
        "private List<Order> orders;",
        "@OneToMany(fetch = FetchType.LAZY)\n" +
        "private List<Order> orders;\n" +
        "// Load explicitly: @Query(\"SELECT u FROM User u JOIN FETCH u.orders WHERE u.id = :id\")"
    );

    private static final SecureAlternative UNBOUNDED_FIX = new SecureAlternative(
        "Query without LIMIT/pagination fetches the entire table. " +
        "Add LIMIT or use Spring Data Pageable for bounded results.",
        "SELECT name, email FROM users",
        "SELECT name, email FROM users LIMIT 100\n" +
        "// Or with Spring Data:\n" +
        "Page<User> findAll(Pageable pageable);"
    );

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        String methodName = call.getNameAsString();

        // Check for query/find methods inside loops (N+1)
        if (isQueryMethod(methodName, call) && ASTHelpers.isInsideLoop(call)) {
            ctx.report(this, call,
                "Database query inside a loop (N+1 problem). " + methodName + "() is called per iteration " +
                "instead of using a single batch query.",
                Severity.HIGH, N_PLUS_1_FIX);
            return;
        }

        // Check for findAll() + stream().filter() pattern
        if (methodName.equals("filter")) {
            checkFindAllFilter(call, ctx);
        }

        // Check for unbounded SELECT (no LIMIT) in SQL sinks
        if (QUERY_METHODS.contains(methodName) && !call.getArguments().isEmpty()) {
            checkUnboundedQuery(call, ctx);
        }
    }

    @Override
    public void visit(NormalAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);
        checkEagerFetch(ann, ctx);
    }

    @Override
    public void visit(SingleMemberAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);
    }

    private boolean isQueryMethod(String methodName, MethodCallExpr call) {
        // Direct DB methods — always flag regardless of scope
        if (QUERY_METHODS.contains(methodName)) return true;

        // find/get/load/fetch methods — typically Spring Data repository patterns
        for (String prefix : FIND_METHODS_PREFIXES) {
            if (methodName.startsWith(prefix)) return true;
        }
        if (methodName.equals("findById")) return true;

        // Generic "query" method — only flag if scope looks like a database object
        if (methodName.equals("query") && call.getScope().isPresent()) {
            String scope = call.getScope().get().toString().toLowerCase();
            for (String indicator : DB_SCOPE_INDICATORS) {
                if (scope.contains(indicator)) return true;
            }
        }

        return false;
    }

    private void checkFindAllFilter(MethodCallExpr filterCall, RuleContext ctx) {
        // Look for pattern: xxx.findAll().stream().filter(...)
        // or: xxx.findAll(...).stream().filter(...)
        if (filterCall.getScope().isEmpty()) return;
        Expression scope = filterCall.getScope().get();

        // Walk the method call chain backwards: filter <- stream <- findAll
        if (scope instanceof MethodCallExpr streamCall && streamCall.getNameAsString().equals("stream")) {
            if (streamCall.getScope().isPresent()) {
                Expression streamScope = streamCall.getScope().get();
                if (streamScope instanceof MethodCallExpr dataCall) {
                    String dataMethod = dataCall.getNameAsString();
                    if (dataMethod.equals("findAll") || dataMethod.equals("getAll")
                        || dataMethod.equals("loadAll") || dataMethod.equals("fetchAll")) {
                        ctx.report(this, filterCall,
                            "findAll() followed by stream().filter() fetches all records then filters in Java. " +
                            "Move the filter to the SQL WHERE clause.",
                            Severity.MEDIUM, FIND_ALL_FILTER_FIX);
                    }
                }
            }
        }
    }

    private void checkEagerFetch(NormalAnnotationExpr ann, RuleContext ctx) {
        String annName = ann.getNameAsString();
        if (!Set.of("OneToMany", "ManyToMany", "ManyToOne", "OneToOne").contains(annName)) return;

        for (var pair : ann.getPairs()) {
            if (pair.getNameAsString().equals("fetch")) {
                String value = pair.getValue().toString();
                if (value.contains("EAGER")) {
                    // Check if the field type is a collection (OneToMany/ManyToMany are the worst offenders)
                    if (annName.equals("OneToMany") || annName.equals("ManyToMany")) {
                        ctx.report(this, ann,
                            "FetchType.EAGER on @" + annName + " loads the entire related collection on every query. " +
                            "Use LAZY fetch and JOIN FETCH when needed.",
                            Severity.MEDIUM, EAGER_FETCH_FIX);
                    }
                }
            }
        }
    }

    private void checkUnboundedQuery(MethodCallExpr call, RuleContext ctx) {
        Expression arg = call.getArgument(0);
        var sqlOpt = ASTHelpers.getStringLiteralValue(arg);
        if (sqlOpt.isEmpty()) return;

        String sql = sqlOpt.get().toUpperCase();
        if (ASTHelpers.isInsideRemediationExample(call)) return;
        if (ASTHelpers.isInsideConstantDefinition(call)) return;

        // Only check SELECT statements
        if (!sql.contains("SELECT")) return;

        // Skip if already has a bounding clause
        if (sql.contains("LIMIT") || sql.contains("FETCH") || sql.contains("TOP ")
            || sql.contains("OFFSET") || sql.contains("ROWNUM")
            || sql.contains("WHERE") || sql.contains("BY ID")
            || sql.contains("= ?") || sql.contains("= :")) return;

        ctx.report(this, call,
            "Unbounded SELECT query without WHERE clause or LIMIT. " +
            "This fetches the entire table and can cause memory/performance issues.",
            Severity.LOW, UNBOUNDED_FIX);
    }
}
