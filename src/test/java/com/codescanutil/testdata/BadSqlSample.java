package com.codescanutil.testdata;

import java.sql.*;
import java.util.List;
import java.util.stream.Collectors;

public class BadSqlSample {

    private Object entityManager;
    private Object userRepository;

    // ====== CX-SQLQ-001: SQL Anti-Patterns ======

    // SELECT *
    public void selectStar(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE id = 1");
    }

    // UPDATE without WHERE
    public void updateNoWhere(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeUpdate("UPDATE users SET status = 'inactive'");
    }

    // DELETE without WHERE
    public void deleteNoWhere(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeUpdate("DELETE FROM sessions");
    }

    // LIKE with leading wildcard
    public void likeLeadingWildcard(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT name FROM products WHERE name LIKE '%phone%'");
    }

    // ORDER BY without LIMIT
    public void orderByNoLimit(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT name FROM users ORDER BY created_at DESC");
    }

    // SELECT DISTINCT
    public void selectDistinct(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT DISTINCT u.name FROM users u JOIN orders o ON u.id = o.user_id");
    }

    // OR in WHERE
    public void orInWhere(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT id FROM users WHERE status = 'active' OR role = 'admin'");
    }

    // ====== CX-SQLQ-002: Inefficient Data Access ======

    // N+1: executeQuery inside a loop
    public void nPlusOneLoop(Connection conn, List<Integer> ids) throws Exception {
        Statement stmt = conn.createStatement();
        for (int id : ids) {
            stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
        }
    }

    // N+1: findById inside a loop
    public void findByIdInLoop(List<Long> ids) {
        for (Long id : ids) {
            findById(id);
        }
    }

    // ====== SAFE PATTERNS (should NOT trigger SQL Quality) ======

    // Proper query with specific columns and LIMIT
    public void safeQuery(Connection conn) throws Exception {
        PreparedStatement ps = conn.prepareStatement(
            "SELECT id, name, email FROM users WHERE active = ? ORDER BY name LIMIT 50");
        ps.setBoolean(1, true);
    }

    // UPDATE with WHERE
    public void safeUpdate(Connection conn) throws Exception {
        PreparedStatement ps = conn.prepareStatement(
            "UPDATE users SET status = 'inactive' WHERE last_login < ?");
        ps.setString(1, "2024-01-01");
    }

    // DELETE with WHERE
    public void safeDelete(Connection conn) throws Exception {
        PreparedStatement ps = conn.prepareStatement(
            "DELETE FROM sessions WHERE expired_at < ?");
        ps.setString(1, "2024-01-01");
    }

    private Object findById(Long id) { return null; }
}
