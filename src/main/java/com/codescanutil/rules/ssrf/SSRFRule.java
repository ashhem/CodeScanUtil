package com.codescanutil.rules.ssrf;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.codescanutil.util.TaintTracker;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class SSRFRule extends AbstractASTRule {

    private static final Set<String> HTTP_CLIENT_METHODS = Set.of(
        "getForObject", "getForEntity", "postForObject", "postForEntity",
        "exchange", "execute", "put", "delete", "patchForObject"
    );

    private static final Set<String> URL_OPEN_METHODS = Set.of(
        "openConnection", "openStream"
    );

    private static final Set<String> URL_VALIDATORS = Set.of(
        "validate", "isAllowed", "isSafe", "whitelist", "allowlist"
    );

    private static final SecureAlternative FIX = new SecureAlternative(
        "Validate URLs against an allowlist of permitted domains/IPs. Never allow user input to control " +
        "the full URL. Block internal/private IP ranges (10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x).",
        "URL url = new URL(userInput);\n" +
        "InputStream in = url.openStream();",
        "URI uri = URI.create(userInput);\n" +
        "String host = uri.getHost();\n" +
        "if (!ALLOWED_HOSTS.contains(host)) {\n" +
        "    throw new SecurityException(\"SSRF: host not allowed: \" + host);\n" +
        "}\n" +
        "// Also validate the resolved IP is not a private/internal address"
    );

    private final TaintTracker taintTracker = new TaintTracker();

    @Override public String id() { return "CX-SSRF-001"; }
    @Override public String name() { return "Server_Side_Request_Forgery"; }
    @Override public int cweId() { return 918; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(ObjectCreationExpr creation, RuleContext ctx) {
        super.visit(creation, ctx);

        // new URL(tainted)
        if (creation.getTypeAsString().equals("URL")) {
            checkTaintedArg(creation, creation.getArguments().isEmpty() ? null : creation.getArgument(0), ctx,
                "Potential SSRF: user-controlled URL in new URL() constructor.");
        }

        // new HttpGet(tainted), new HttpPost(tainted) — Apache HttpClient
        String type = creation.getTypeAsString();
        if (type.equals("HttpGet") || type.equals("HttpPost") || type.equals("HttpPut") || type.equals("HttpDelete")) {
            checkTaintedArg(creation, creation.getArguments().isEmpty() ? null : creation.getArgument(0), ctx,
                "Potential SSRF: user-controlled URL in " + type + " constructor.");
        }
    }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // URL.openConnection() / URL.openStream() on tainted URL
        if (URL_OPEN_METHODS.contains(call.getNameAsString())) {
            if (call.getScope().isPresent()) {
                checkTaintedArg(call, call.getScope().get(), ctx,
                    "Potential SSRF: " + call.getNameAsString() + "() called on user-controlled URL.");
            }
        }

        // RestTemplate methods
        if (HTTP_CLIENT_METHODS.contains(call.getNameAsString())) {
            if (ASTHelpers.isScopeNamed(call, "restTemplate", "RestTemplate", "template")) {
                if (!call.getArguments().isEmpty()) {
                    checkTaintedArg(call, call.getArgument(0), ctx,
                        "Potential SSRF: user-controlled URL in RestTemplate." + call.getNameAsString() + "().");
                }
            }
        }

        // WebClient.create(tainted)
        if (call.getNameAsString().equals("create")) {
            if (ASTHelpers.isScopeNamed(call, "WebClient")) {
                if (!call.getArguments().isEmpty()) {
                    checkTaintedArg(call, call.getArgument(0), ctx,
                        "Potential SSRF: user-controlled URL in WebClient.create().");
                }
            }
        }

        // Jsoup.connect(tainted)
        if (call.getNameAsString().equals("connect")) {
            if (ASTHelpers.isScopeNamed(call, "Jsoup")) {
                if (!call.getArguments().isEmpty()) {
                    checkTaintedArg(call, call.getArgument(0), ctx,
                        "Potential SSRF: user-controlled URL in Jsoup.connect().");
                }
            }
        }

        // OkHttp Request.Builder().url(tainted)
        if (call.getNameAsString().equals("url")) {
            if (ASTHelpers.isScopeNamed(call, "Builder", "builder", "Request")) {
                if (!call.getArguments().isEmpty()) {
                    checkTaintedArg(call, call.getArgument(0), ctx,
                        "Potential SSRF: user-controlled URL in OkHttp Request.Builder.url().");
                }
            }
        }

        // HttpRequest.newBuilder().uri(tainted)
        if (call.getNameAsString().equals("uri")) {
            if (!call.getArguments().isEmpty()) {
                checkTaintedArg(call, call.getArgument(0), ctx,
                    "Potential SSRF: user-controlled URL in HttpRequest.uri().");
            }
        }
    }

    private void checkTaintedArg(com.github.javaparser.ast.Node node, Expression arg, RuleContext ctx, String message) {
        if (arg == null) return;
        if (arg instanceof StringLiteralExpr) return;
        if (taintTracker.isSanitized(arg, URL_VALIDATORS)) return;

        var enclosing = ASTHelpers.getEnclosingMethod(node);
        if (enclosing.isEmpty()) return;

        Set<String> tainted = taintTracker.getTaintedVariables(enclosing.get(), ctx.getClassAnnotations());
        if (taintTracker.isExpressionTainted(arg, tainted)) {
            ctx.report(this, node, message, FIX);
        }
    }
}
