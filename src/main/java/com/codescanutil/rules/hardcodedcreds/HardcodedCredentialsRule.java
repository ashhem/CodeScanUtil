package com.codescanutil.rules.hardcodedcreds;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.github.javaparser.ast.expr.*;

import java.util.Set;
import java.util.regex.Pattern;

public class HardcodedCredentialsRule extends AbstractASTRule {

    private static final String RULE_ID = "CX-CRED-001";
    private static final String RULE_NAME = "Use_Of_Hardcoded_Password";
    private static final int CWE_ID = 798;

    private static final Set<String> CREDENTIAL_NAMES = Set.of(
        "password", "passwd", "pwd", "secret", "apikey", "api_key",
        "apisecret", "api_secret", "token", "accesstoken", "access_token",
        "privatekey", "private_key", "clientsecret", "client_secret",
        "authtoken", "auth_token", "credentials", "connectionstring",
        "encryptionkey", "encryption_key", "masterkey", "master_key",
        "signingkey", "signing_key", "secretkey", "secret_key",
        "dbpassword", "db_password"
    );

    private static final Set<String> PLACEHOLDER_VALUES = Set.of(
        "", "null", "none", "n/a", "changeme", "password", "test",
        "example", "dummy", "default", "todo", "xxx", "***",
        "replace_me", "your_password_here", "changeit"
    );

    private static final Set<String> KEY_NAME_SUFFIXES = Set.of(
        "_field", "_key", "_name", "_param", "_header", "_column",
        "_property", "_attr", "_label", "_tag", "_env"
    );

    private static final Pattern JDBC_URL_WITH_PASSWORD = Pattern.compile(
        "jdbc:.*password=.+", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern MONGODB_URI = Pattern.compile(
        "mongodb://[^:]+:.+@"
    );

    private static final Pattern JWT_PATTERN = Pattern.compile(
        "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"
    );

    private static final Pattern AWS_KEY_PATTERN = Pattern.compile(
        "AKIA[0-9A-Z]{16}"
    );

    private static final Set<String> SETTER_METHODS = Set.of(
        "setPassword", "setSecret", "setApiKey", "setToken",
        "setCredentials", "setPrivateKey", "setSecretKey"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Never hardcode credentials in source code. Use environment variables (System.getenv()), " +
        "external configuration (@Value(\"${property}\")), or a secrets manager (Vault, AWS Secrets Manager).",
        "String password = \"myS3cretP@ss\";",
        "String password = System.getenv(\"DB_PASSWORD\");\n" +
        "// Or with Spring:\n" +
        "// @Value(\"${db.password}\") private String password;"
    );

    private static final SecureAlternative CONN_STRING_FIX = new SecureAlternative(
        "Never embed credentials in connection strings. Use environment variables or external configuration.",
        "String url = \"jdbc:mysql://host/db?password=secret123\";",
        "String url = \"jdbc:mysql://host/db\";\n" +
        "String password = System.getenv(\"DB_PASSWORD\");\n" +
        "Connection conn = DriverManager.getConnection(url, user, password);"
    );

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return RULE_NAME; }
    @Override public int cweId() { return CWE_ID; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(VariableDeclarationExpr vde, RuleContext ctx) {
        super.visit(vde, ctx);
        vde.getVariables().forEach(v -> {
            if (v.getInitializer().isEmpty()) return;
            Expression init = v.getInitializer().get();

            String varName = v.getNameAsString().toLowerCase();

            // Check if variable name looks like a credential
            if (isCredentialName(varName) && init instanceof StringLiteralExpr strLit) {
                String value = strLit.getValue();
                if (isRealCredentialValue(value) && !isKeyNameConstant(v.getNameAsString())) {
                    Severity sev = ctx.isTestFile() ? Severity.INFO : Severity.HIGH;
                    ctx.report(this, v,
                        "Hardcoded credential detected in variable '" + v.getNameAsString() + "'.",
                        sev, FIX);
                }
            }

            // Check for connection strings with embedded passwords
            if (init instanceof StringLiteralExpr strLit) {
                checkConnectionString(strLit, ctx);
            }
        });
    }

    @Override
    public void visit(FieldAccessExpr fae, RuleContext ctx) {
        super.visit(fae, ctx);
    }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // Check setter methods with literal arguments
        if (SETTER_METHODS.contains(call.getNameAsString())) {
            if (!call.getArguments().isEmpty() && call.getArgument(0) instanceof StringLiteralExpr strLit) {
                if (isRealCredentialValue(strLit.getValue())) {
                    ctx.report(this, call,
                        "Hardcoded credential passed to " + call.getNameAsString() + "().",
                        FIX);
                }
            }
        }

        // Check DriverManager.getConnection(url, user, literal_password)
        if (call.getNameAsString().equals("getConnection") && call.getArguments().size() == 3) {
            Expression passwordArg = call.getArgument(2);
            if (passwordArg instanceof StringLiteralExpr strLit && isRealCredentialValue(strLit.getValue())) {
                ctx.report(this, call,
                    "Hardcoded password in DriverManager.getConnection() call.",
                    FIX);
            }
        }
    }

    @Override
    public void visit(StringLiteralExpr strLit, RuleContext ctx) {
        super.visit(strLit, ctx);

        String value = strLit.getValue();

        // Check for JWT tokens
        if (JWT_PATTERN.matcher(value).find()) {
            ctx.report(this, strLit,
                "Possible hardcoded JWT token detected.",
                ctx.isTestFile() ? Severity.INFO : Severity.HIGH, FIX);
            return;
        }

        // Check for AWS keys
        if (AWS_KEY_PATTERN.matcher(value).find()) {
            ctx.report(this, strLit,
                "Possible hardcoded AWS access key detected.",
                ctx.isTestFile() ? Severity.INFO : Severity.HIGH, FIX);
        }
    }

    private void checkConnectionString(StringLiteralExpr strLit, RuleContext ctx) {
        String value = strLit.getValue();
        if (JDBC_URL_WITH_PASSWORD.matcher(value).matches()) {
            ctx.report(this, strLit,
                "Connection string contains embedded password.",
                CONN_STRING_FIX);
        }
        if (MONGODB_URI.matcher(value).find()) {
            ctx.report(this, strLit,
                "MongoDB connection URI contains embedded credentials.",
                CONN_STRING_FIX);
        }
    }

    private boolean isCredentialName(String lowerName) {
        for (String cred : CREDENTIAL_NAMES) {
            if (lowerName.contains(cred)) return true;
        }
        return false;
    }

    private boolean isRealCredentialValue(String value) {
        if (value == null || value.length() < 3) return false;
        return !PLACEHOLDER_VALUES.contains(value.toLowerCase().trim());
    }

    private boolean isKeyNameConstant(String varName) {
        String lower = varName.toLowerCase();
        for (String suffix : KEY_NAME_SUFFIXES) {
            if (lower.endsWith(suffix)) return true;
        }
        return false;
    }
}
