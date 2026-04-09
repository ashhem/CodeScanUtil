package com.codescanutil.rules.weakcrypto;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class WeakCryptographyRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-CRYPTO-001";
    private static final String RULE_NAME = "Use_of_Broken_Cryptographic_Algorithm";
    private static final int CWE_ID = 327;

    private static final Set<String> WEAK_HASH_ALGORITHMS = Set.of(
        "MD5", "MD2", "MD4", "SHA-1", "SHA1"
    );

    private static final Set<String> WEAK_CIPHER_ALGORITHMS = Set.of(
        "DES", "DESede", "RC2", "RC4", "Blowfish"
    );

    private static final Set<String> INSECURE_TLS = Set.of(
        "SSL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1"
    );

    private static final SecureAlternative HASH_FIX = new SecureAlternative(
        "Use SHA-256 or SHA-3 for general hashing. Use bcrypt, scrypt, or Argon2 for password hashing.",
        "MessageDigest md = MessageDigest.getInstance(\"MD5\");",
        "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n" +
        "// For passwords: use BCrypt.hashpw(password, BCrypt.gensalt())"
    );

    private static final SecureAlternative CIPHER_FIX = new SecureAlternative(
        "Use AES-256 in GCM mode for encryption. Never use ECB mode.",
        "Cipher cipher = Cipher.getInstance(\"DES/ECB/PKCS5Padding\");",
        "Cipher cipher = Cipher.getInstance(\"AES/GCM/NoPadding\");"
    );

    private static final SecureAlternative ECB_FIX = new SecureAlternative(
        "ECB mode encrypts each block independently, leaking patterns. Use GCM (authenticated) or CBC mode.",
        "Cipher cipher = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");",
        "Cipher cipher = Cipher.getInstance(\"AES/GCM/NoPadding\");"
    );

    private static final SecureAlternative HARDCODED_KEY_FIX = new SecureAlternative(
        "Never hardcode cryptographic keys or IVs. Generate them dynamically using SecureRandom.",
        "new SecretKeySpec(\"hardcodedkey12345\".getBytes(), \"AES\");",
        "KeyGenerator keyGen = KeyGenerator.getInstance(\"AES\");\n" +
        "keyGen.init(256);\n" +
        "SecretKey key = keyGen.generateKey();"
    );

    private static final SecureAlternative TLS_FIX = new SecureAlternative(
        "Use TLSv1.2 or TLSv1.3. Older versions have known vulnerabilities.",
        "SSLContext.getInstance(\"TLSv1\");",
        "SSLContext.getInstance(\"TLSv1.3\");"
    );

    private static final SecureAlternative WEAK_KEY_FIX = new SecureAlternative(
        "Use RSA 2048-bit or higher. For AES, use 256-bit keys.",
        "keyPairGen.initialize(1024);",
        "keyPairGen.initialize(2048); // or 4096 for higher security"
    );

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        if (call.getNameAsString().equals("getInstance")) {
            checkGetInstance(call, ctx);
        }

        // Check Apache Commons DigestUtils
        checkDigestUtils(call, ctx);

        // Check weak key sizes
        if (call.getNameAsString().equals("initialize") || call.getNameAsString().equals("init")) {
            checkKeySize(call, ctx);
        }
    }

    @Override
    public void visit(ObjectCreationExpr creation, RuleContext ctx) {
        super.visit(creation, ctx);
        String typeName = creation.getTypeAsString();

        // Check hardcoded SecretKeySpec
        if (typeName.equals("SecretKeySpec") || typeName.contains("SecretKeySpec")) {
            checkHardcodedKey(creation, ctx);
        }

        // Check hardcoded IvParameterSpec
        if (typeName.equals("IvParameterSpec") || typeName.contains("IvParameterSpec")) {
            checkHardcodedIv(creation, ctx);
        }
    }

    private void checkGetInstance(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);

        var optValue = ASTHelpers.getStringLiteralValue(arg);
        if (optValue.isEmpty()) return;
        String algorithm = optValue.get().trim();

        // Check scope to determine context
        String scope = call.getScope().map(Object::toString).orElse("");

        // MessageDigest — weak hash
        if (scope.contains("MessageDigest")) {
            if (WEAK_HASH_ALGORITHMS.contains(algorithm.toUpperCase())) {
                Severity sev = isNonSecurityHashContext(call) ? Severity.INFO : Severity.HIGH;
                ctx.report(this, call,
                    "Weak hash algorithm '" + algorithm + "' used. " +
                    (sev == Severity.INFO ? "Appears to be non-security context (checksum/ETag)." :
                        "MD5 and SHA-1 are cryptographically broken."),
                    sev, HASH_FIX);
            }
            return;
        }

        // Cipher — weak algorithm or ECB mode
        if (scope.contains("Cipher")) {
            String[] parts = algorithm.split("/");
            String algo = parts[0];
            String mode = parts.length > 1 ? parts[1] : "";

            if (WEAK_CIPHER_ALGORITHMS.contains(algo)) {
                ctx.report(this, call,
                    "Weak cipher algorithm '" + algo + "' used. " +
                    "DES, 3DES, RC2, RC4, and Blowfish are considered insecure.",
                    CIPHER_FIX);
                return;
            }

            if (mode.equalsIgnoreCase("ECB")) {
                ctx.report(this, call,
                    "ECB mode used with '" + algo + "'. ECB leaks data patterns and should not be used.",
                    ECB_FIX);
                return;
            }

            // Bare "AES" defaults to ECB in most JCE providers
            if (algorithm.equals("AES")) {
                ctx.report(this, call,
                    "Cipher.getInstance(\"AES\") defaults to ECB mode in most JCE providers. " +
                    "Specify mode and padding explicitly.",
                    Severity.MEDIUM, ECB_FIX);
            }
            return;
        }

        // SSLContext — insecure TLS
        if (scope.contains("SSLContext")) {
            if (INSECURE_TLS.contains(algorithm)) {
                ctx.report(this, call,
                    "Insecure TLS/SSL version '" + algorithm + "'. " +
                    "Use TLSv1.2 or TLSv1.3.",
                    TLS_FIX);
            }
        }
    }

    private void checkDigestUtils(MethodCallExpr call, RuleContext ctx) {
        String name = call.getNameAsString();
        if (name.startsWith("md5") || name.startsWith("getMd5")) {
            ctx.report(this, call,
                "MD5 hash used via DigestUtils." + name + "(). MD5 is cryptographically broken.",
                HASH_FIX);
        } else if (name.startsWith("sha1") || name.startsWith("getSha1")) {
            ctx.report(this, call,
                "SHA-1 hash used via DigestUtils." + name + "(). SHA-1 is cryptographically broken.",
                HASH_FIX);
        }
    }

    private void checkKeySize(MethodCallExpr call, RuleContext ctx) {
        if (call.getArguments().isEmpty()) return;
        Expression arg = call.getArgument(0);
        if (!(arg instanceof IntegerLiteralExpr intLit)) return;

        int keySize = intLit.asNumber().intValue();

        // Try to determine if this is RSA or AES context
        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return;

        String methodBody = enclosing.get().toString();
        if (methodBody.contains("RSA") && keySize < 2048) {
            ctx.report(this, call,
                "RSA key size " + keySize + " bits is too small. Minimum recommended is 2048 bits.",
                WEAK_KEY_FIX);
        }
    }

    private void checkHardcodedKey(ObjectCreationExpr creation, RuleContext ctx) {
        if (creation.getArguments().isEmpty()) return;
        Expression firstArg = creation.getArgument(0);

        // Check for literal byte arrays or .getBytes() on a string literal
        if (isHardcodedBytes(firstArg)) {
            ctx.report(this, creation,
                "Hardcoded cryptographic key in SecretKeySpec. " +
                "Keys must be generated dynamically or loaded from a secure key store.",
                HARDCODED_KEY_FIX);
        }
    }

    private void checkHardcodedIv(ObjectCreationExpr creation, RuleContext ctx) {
        if (creation.getArguments().isEmpty()) return;
        Expression firstArg = creation.getArgument(0);

        if (isHardcodedBytes(firstArg)) {
            ctx.report(this, creation,
                "Hardcoded initialization vector (IV) in IvParameterSpec. " +
                "IVs must be generated randomly using SecureRandom.",
                HARDCODED_KEY_FIX);
        }
    }

    private boolean isHardcodedBytes(Expression expr) {
        // new byte[] {1, 2, 3, ...}
        if (expr instanceof ArrayCreationExpr) return true;
        if (expr instanceof ArrayInitializerExpr) return true;

        // "key".getBytes()
        if (expr instanceof MethodCallExpr call && call.getNameAsString().equals("getBytes")) {
            if (call.getScope().isPresent() && call.getScope().get() instanceof StringLiteralExpr) {
                return true;
            }
        }

        return false;
    }

    private boolean isNonSecurityHashContext(MethodCallExpr call) {
        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return false;

        String methodName = enclosing.get().getNameAsString().toLowerCase();
        return methodName.contains("checksum") || methodName.contains("hash") ||
               methodName.contains("etag") || methodName.contains("fingerprint") ||
               methodName.contains("cache") || methodName.contains("digest");
    }
}
