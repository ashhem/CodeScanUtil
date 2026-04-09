package com.codescanutil.testdata;

import java.sql.*;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;
import java.security.MessageDigest;
import javax.net.ssl.SSLContext;
import java.io.*;
import java.net.URL;
import java.nio.file.*;

// Simulating Spring annotations
@interface RestController {}
@interface RequestMapping { String value() default ""; }
@interface RequestParam {}
@interface GetMapping { String value() default ""; }
@interface PostMapping { String value() default ""; }

@RestController
public class VulnerableSample {

    private Object log = null; // Placeholder for logger

    // ====== CX-CRED-001: Hardcoded Credentials ======
    private String password = "SuperSecret123!";
    private String apiKey = "sk-1234567890abcdef";
    private String dbUrl = "jdbc:mysql://host/db?password=secret123";

    // ====== CX-SQL-001: SQL Injection ======
    public void unsafeQuery(Connection conn, String userName) throws Exception {
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE name = '" + userName + "'";
        ResultSet rs = stmt.executeQuery(query);
    }

    public void unsafeJdbcDirect(Connection conn, String input) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM orders WHERE id = " + input);
    }

    // ====== CX-CRYPTO-001: Weak Cryptography ======
    public void weakHash() throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
    }

    public void weakCipher() throws Exception {
        Cipher des = Cipher.getInstance("DES/ECB/PKCS5Padding");
        Cipher aesEcb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher bareAes = Cipher.getInstance("AES");
    }

    public void hardcodedKey() throws Exception {
        SecretKeySpec key = new SecretKeySpec("mySecretKey12345".getBytes(), "AES");
        IvParameterSpec iv = new IvParameterSpec(new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16});
    }

    public void insecureTls() throws Exception {
        SSLContext ssl = SSLContext.getInstance("TLSv1");
    }

    // ====== CX-CMD-001: Command Injection ======
    public void commandInjection(String userInput) throws Exception {
        Runtime.getRuntime().exec("cmd /c " + userInput);
        ProcessBuilder pb = new ProcessBuilder("bash", "-c", userInput);
    }

    // ====== CX-PATH-001: Path Traversal ======
    public void pathTraversal(@RequestParam String fileName) throws Exception {
        File file = new File("/uploads/" + fileName);
        InputStream is = new FileInputStream(new File(fileName));
    }

    // ====== CX-DESER-001: Insecure Deserialization ======
    public void insecureDeserialization(InputStream input) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(input);
        Object obj = ois.readObject();
    }

    // ====== CX-CSRF-001: Missing CSRF Protection ======
    // (Would normally be in a SecurityConfig class)
    public void configureSecurity(Object http) throws Exception {
        // Simulating http.csrf().disable();
    }

    // ====== CX-EXCEPT-001: Exception Handling ======
    public void emptyCatch() {
        try {
            int x = 1 / 0;
        } catch (ArithmeticException e) {
            // empty catch block
        }
    }

    public void broadCatch() {
        try {
            doSomething();
        } catch (Exception e) {
            System.out.println("Error");
        }
    }

    public void stackTraceExposure() {
        try {
            doSomething();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void missingTryWithResources() {
        try {
            InputStream is = new FileInputStream("file.txt");
            is.read();
        } catch (Exception e) {
            System.out.println("Error");
        }
    }

    // ====== SAFE PATTERNS (should NOT trigger) ======
    public void safeQuery(Connection conn, String userName) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, userName);
    }

    public void safeHash() throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
    }

    public void safeCipher() throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    }

    // Field name constant — not a credential
    private static final String PASSWORD_FIELD = "password";
    private String testPassword = "test";

    private void doSomething() throws Exception {}
}
