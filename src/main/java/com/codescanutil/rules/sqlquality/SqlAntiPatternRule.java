package com.codescanutil.rules.sqlquality;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.expr.*;

import java.util.Set;
import java.util.regex.Pattern;

public class SqlAntiPatternRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-SQLQ-001";
    private static final String RULE_NAME = "SQL_Anti_Pattern";
    private static final int CWE_ID = 1049;

    private static final Set<String> SQL_SINK_METHODS = Set.of(
        "executeQuery", "executeUpdate", "execute", "addBatch",
        "createQuery", "createNativeQuery", "createSQLQuery",
        "query", "queryForObject", "queryForList", "queryForMap",
        "queryForRowSet", "update", "batchUpdate"
    );

    private static final Pattern SELECT_STAR = Pattern.compile(
        "SELECT\\s+\\*", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern UPDATE_NO_WHERE = Pattern.compile(
        "UPDATE\\s+\\w+\\s+SET\\s+(?!.*WHERE)", Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final Pattern DELETE_NO_WHERE = Pattern.compile(
        "DELETE\\s+FROM\\s+\\w+\\s*(?!.*WHERE)", Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final Pattern LIKE_LEADING_WILDCARD = Pattern.compile(
        "LIKE\\s+'%", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern ORDER_BY = Pattern.compile(
        "ORDER\\s+BY", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern HAS_LIMIT = Pattern.compile(
        "\\b(LIMIT|FETCH|TOP|OFFSET|ROWNUM)\\b", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SELECT_DISTINCT = Pattern.compile(
        "SELECT\\s+DISTINCT", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern WHERE_OR = Pattern.compile(
        "WHERE\\s+.*\\bOR\\b", Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final SecureAlternative SELECT_STAR_FIX = new SecureAlternative(
        "Specify only the columns you need. SELECT * fetches unnecessary data, wastes bandwidth, " +
        "and breaks when the schema changes.",
        "SELECT * FROM users WHERE id = ?",
        "SELECT id, name, email FROM users WHERE id = ?"
    );

    private static final SecureAlternative UPDATE_NO_WHERE_FIX = new SecureAlternative(
        "Always include a WHERE clause in UPDATE statements. Without it, ALL rows in the table will be modified.",
        "UPDATE users SET status = 'inactive'",
        "UPDATE users SET status = 'inactive' WHERE last_login < '2024-01-01'"
    );

    private static final SecureAlternative DELETE_NO_WHERE_FIX = new SecureAlternative(
        "Always include a WHERE clause in DELETE statements. Without it, ALL rows in the table will be deleted.",
        "DELETE FROM sessions",
        "DELETE FROM sessions WHERE expired_at < NOW()"
    );

    private static final SecureAlternative LIKE_WILDCARD_FIX = new SecureAlternative(
        "Leading wildcard in LIKE prevents index usage, causing a full table scan. " +
        "Consider full-text search or restructure the query.",
        "SELECT * FROM products WHERE name LIKE '%phone%'",
        "-- Use full-text search:\n" +
        "SELECT * FROM products WHERE MATCH(name) AGAINST('phone')\n" +
        "-- Or use a suffix/prefix search:\n" +
        "SELECT * FROM products WHERE name LIKE 'phone%'"
    );

    private static final SecureAlternative ORDER_BY_FIX = new SecureAlternative(
        "ORDER BY without LIMIT sorts the entire result set in memory. " +
        "Add LIMIT/pagination to bound the result.",
        "SELECT name FROM users ORDER BY created_at DESC",
        "SELECT name FROM users ORDER BY created_at DESC LIMIT 100"
    );

    private static final SecureAlternative DISTINCT_FIX = new SecureAlternative(
        "SELECT DISTINCT often indicates a JOIN that produces duplicates. " +
        "Review if a proper JOIN condition or GROUP BY eliminates the need for DISTINCT.",
        "SELECT DISTINCT u.name FROM users u JOIN orders o ON u.id = o.user_id",
        "SELECT u.name FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)"
    );

    private static final SecureAlternative OR_FIX = new SecureAlternative(
        "OR in WHERE clause can prevent index usage. Consider UNION or restructure for better performance.",
        "SELECT * FROM users WHERE status = 'active' OR role = 'admin'",
        "SELECT * FROM users WHERE status = 'active'\n" +
        "UNION\n" +
        "SELECT * FROM users WHERE role = 'admin'"
    );

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.MEDIUM; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        if (!SQL_SINK_METHODS.contains(call.getNameAsString())) return;
        if (call.getArguments().isEmpty()) return;

        Expression arg = call.getArgument(0);
        var sqlOpt = ASTHelpers.getStringLiteralValue(arg);
        if (sqlOpt.isEmpty()) return;

        String sql = sqlOpt.get();
        checkSqlPatterns(sql, call, ctx);
    }

    @Override
    public void visit(SingleMemberAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);
        if (ann.getNameAsString().equals("Query")) {
            var sqlOpt = ASTHelpers.getStringLiteralValue(ann.getMemberValue());
            if (sqlOpt.isPresent()) {
                checkSqlPatterns(sqlOpt.get(), ann, ctx);
            }
        }
    }

    @Override
    public void visit(NormalAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);
        if (ann.getNameAsString().equals("Query")) {
            for (var pair : ann.getPairs()) {
                if (pair.getNameAsString().equals("value")) {
                    var sqlOpt = ASTHelpers.getStringLiteralValue(pair.getValue());
                    if (sqlOpt.isPresent()) {
                        checkSqlPatterns(sqlOpt.get(), ann, ctx);
                    }
                }
            }
        }
    }

    private void checkSqlPatterns(String sql, com.github.javaparser.ast.Node node, RuleContext ctx) {
        if (ASTHelpers.isInsideRemediationExample(node)) return;
        if (ASTHelpers.isInsideConstantDefinition(node)) return;

        // UPDATE without WHERE — HIGH severity
        if (UPDATE_NO_WHERE.matcher(sql).find()) {
            ctx.report(this, node,
                "UPDATE statement without WHERE clause. This will modify ALL rows in the table.",
                Severity.HIGH, UPDATE_NO_WHERE_FIX);
        }

        // DELETE without WHERE — HIGH severity
        if (DELETE_NO_WHERE.matcher(sql).find()) {
            ctx.report(this, node,
                "DELETE statement without WHERE clause. This will delete ALL rows in the table.",
                Severity.HIGH, DELETE_NO_WHERE_FIX);
        }

        // SELECT *
        if (SELECT_STAR.matcher(sql).find()) {
            ctx.report(this, node,
                "SELECT * fetches all columns. Specify only the columns you need.",
                Severity.MEDIUM, SELECT_STAR_FIX);
        }

        // LIKE with leading wildcard
        if (LIKE_LEADING_WILDCARD.matcher(sql).find()) {
            ctx.report(this, node,
                "LIKE with leading wildcard ('%...') prevents index usage, causing a full table scan.",
                Severity.MEDIUM, LIKE_WILDCARD_FIX);
        }

        // ORDER BY without LIMIT
        if (ORDER_BY.matcher(sql).find() && !HAS_LIMIT.matcher(sql).find()) {
            ctx.report(this, node,
                "ORDER BY without LIMIT sorts the entire result set. Add LIMIT for pagination.",
                Severity.LOW, ORDER_BY_FIX);
        }

        // SELECT DISTINCT
        if (SELECT_DISTINCT.matcher(sql).find()) {
            ctx.report(this, node,
                "SELECT DISTINCT may indicate a JOIN producing duplicates. Review if the query can be restructured.",
                Severity.LOW, DISTINCT_FIX);
        }

        // OR in WHERE
        if (WHERE_OR.matcher(sql).find()) {
            ctx.report(this, node,
                "OR in WHERE clause may prevent index usage. Consider UNION or query restructuring.",
                Severity.INFO, OR_FIX);
        }
    }
}
