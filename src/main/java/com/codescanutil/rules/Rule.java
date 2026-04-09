package com.codescanutil.rules;

import com.codescanutil.model.Severity;

public interface Rule {
    String id();
    String name();
    int cweId();
    Severity defaultSeverity();
    void apply(RuleContext ctx);
}
