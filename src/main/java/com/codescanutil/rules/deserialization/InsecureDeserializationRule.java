package com.codescanutil.rules.deserialization;

import com.codescanutil.model.SecureAlternative;
import com.codescanutil.model.Severity;
import com.codescanutil.rules.AbstractASTRule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.util.ASTHelpers;
import com.github.javaparser.ast.expr.*;

import java.util.Set;

public class InsecureDeserializationRule extends AbstractASTRule {

    private static final SecureAlternative OIS_FIX = new SecureAlternative(
        "Avoid Java native deserialization of untrusted data. Use JSON (Jackson/Gson) instead. " +
        "If required, use ObjectInputFilter with an allowlist of permitted classes.",
        "ObjectInputStream ois = new ObjectInputStream(input);\n" +
        "Object obj = ois.readObject();",
        "// Use JSON instead:\n" +
        "ObjectMapper mapper = new ObjectMapper();\n" +
        "MyClass obj = mapper.readValue(input, MyClass.class);\n\n" +
        "// If ObjectInputStream is required:\n" +
        "ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(\"com.myapp.**;!*\");\n" +
        "ois.setObjectInputFilter(filter);"
    );

    private static final SecureAlternative JACKSON_FIX = new SecureAlternative(
        "Never use enableDefaultTyping() on Jackson ObjectMapper — it enables arbitrary class instantiation. " +
        "Use @JsonTypeInfo with a PolymorphicTypeValidator allowlist.",
        "mapper.enableDefaultTyping();",
        "mapper.activateDefaultTyping(\n" +
        "    BasicPolymorphicTypeValidator.builder()\n" +
        "        .allowIfSubType(\"com.myapp.\")\n" +
        "        .build());"
    );

    private static final SecureAlternative XML_FIX = new SecureAlternative(
        "XMLDecoder can deserialize arbitrary objects. Use a safe XML parser (JAXB, Jackson XML) instead.",
        "XMLDecoder decoder = new XMLDecoder(input);\n" +
        "Object obj = decoder.readObject();",
        "// Use JAXB:\n" +
        "JAXBContext ctx = JAXBContext.newInstance(MyClass.class);\n" +
        "MyClass obj = (MyClass) ctx.createUnmarshaller().unmarshal(input);"
    );

    private static final SecureAlternative YAML_FIX = new SecureAlternative(
        "SnakeYAML's Yaml.load() can instantiate arbitrary classes. Use SafeConstructor or loadAs() with a specific type.",
        "Yaml yaml = new Yaml();\n" +
        "Object obj = yaml.load(input);",
        "Yaml yaml = new Yaml(new SafeConstructor());\n" +
        "Map<String, Object> obj = yaml.load(input);"
    );

    @Override public String id() { return "CX-DESER-001"; }
    @Override public String name() { return "Deserialization_of_Untrusted_Data"; }
    @Override public int cweId() { return 502; }
    @Override public Severity defaultSeverity() { return Severity.HIGH; }

    @Override
    public void visit(MethodCallExpr call, RuleContext ctx) {
        super.visit(call, ctx);

        // ObjectInputStream.readObject() / readUnshared()
        if (call.getNameAsString().equals("readObject") || call.getNameAsString().equals("readUnshared")) {
            if (isObjectInputStreamScope(call)) {
                // Check if ObjectInputFilter is configured
                if (!hasObjectInputFilter(call)) {
                    ctx.report(this, call,
                        "Insecure deserialization: ObjectInputStream." + call.getNameAsString() +
                        "() without ObjectInputFilter. This can lead to remote code execution.",
                        OIS_FIX);
                }
            }
        }

        // Jackson enableDefaultTyping() / activateDefaultTyping() without validator
        if (call.getNameAsString().equals("enableDefaultTyping")) {
            ctx.report(this, call,
                "Insecure deserialization: Jackson ObjectMapper.enableDefaultTyping() enables " +
                "arbitrary class instantiation from JSON input.",
                JACKSON_FIX);
        }

        // XStream.fromXML() without security config
        if (call.getNameAsString().equals("fromXML")) {
            if (ASTHelpers.isScopeNamed(call, "xstream", "XStream", "xStream")) {
                if (!hasXStreamSecurity(call)) {
                    ctx.report(this, call,
                        "Potential insecure deserialization: XStream.fromXML() without type allowlist.",
                        Severity.MEDIUM, OIS_FIX);
                }
            }
        }

        // SnakeYAML Yaml.load() (not loadAs with SafeConstructor)
        if (call.getNameAsString().equals("load")) {
            if (ASTHelpers.isScopeNamed(call, "yaml", "Yaml")) {
                ctx.report(this, call,
                    "Potential insecure deserialization: SnakeYAML Yaml.load() can instantiate arbitrary classes. " +
                    "Use SafeConstructor or loadAs() with a specific type.",
                    Severity.MEDIUM, YAML_FIX);
            }
        }

        // SerializationUtils.deserialize()
        if (call.getNameAsString().equals("deserialize")) {
            if (ASTHelpers.isScopeNamed(call, "SerializationUtils")) {
                ctx.report(this, call,
                    "Insecure deserialization: SerializationUtils.deserialize() uses Java native serialization.",
                    OIS_FIX);
            }
        }
    }

    @Override
    public void visit(ObjectCreationExpr creation, RuleContext ctx) {
        super.visit(creation, ctx);

        // new XMLDecoder(...)
        if (creation.getTypeAsString().equals("XMLDecoder")) {
            ctx.report(this, creation,
                "Insecure deserialization: XMLDecoder can deserialize arbitrary objects from XML input.",
                XML_FIX);
        }

        // new ObjectInputStream(...)
        if (creation.getTypeAsString().equals("ObjectInputStream")) {
            ctx.report(this, creation,
                "ObjectInputStream created. Ensure readObject() is protected with an ObjectInputFilter.",
                Severity.MEDIUM, OIS_FIX);
        }
    }

    @Override
    public void visit(NormalAnnotationExpr ann, RuleContext ctx) {
        super.visit(ann, ctx);

        // @JsonTypeInfo(use = Id.CLASS) — dangerous
        if (ann.getNameAsString().equals("JsonTypeInfo")) {
            for (var pair : ann.getPairs()) {
                String value = pair.getValue().toString();
                if (value.contains("Id.CLASS") || value.contains("CLASS") || value.contains("MINIMAL_CLASS")) {
                    ctx.report(this, ann,
                        "Insecure deserialization: @JsonTypeInfo with Id.CLASS allows arbitrary class instantiation.",
                        JACKSON_FIX);
                }
            }
        }
    }

    private boolean isObjectInputStreamScope(MethodCallExpr call) {
        if (call.getScope().isEmpty()) return false;
        String scope = call.getScope().get().toString();
        return scope.contains("ObjectInputStream") || scope.contains("ois") || scope.contains("oin")
            || scope.contains("objectInput") || scope.contains("inputStream");
    }

    private boolean hasObjectInputFilter(MethodCallExpr call) {
        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return false;
        String body = enclosing.get().toString();
        return body.contains("setObjectInputFilter") || body.contains("ObjectInputFilter");
    }

    private boolean hasXStreamSecurity(MethodCallExpr call) {
        var enclosing = ASTHelpers.getEnclosingMethod(call);
        if (enclosing.isEmpty()) return false;
        String body = enclosing.get().toString();
        return body.contains("allowTypes") || body.contains("addPermission")
            || body.contains("setupDefaultSecurity") || body.contains("allowTypesByWildcard");
    }
}
