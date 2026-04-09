package com.codescanutil.model;

public enum Severity {
    HIGH,
    MEDIUM,
    LOW,
    INFO;

    public boolean isAtLeast(Severity threshold) {
        return this.ordinal() <= threshold.ordinal();
    }
}
