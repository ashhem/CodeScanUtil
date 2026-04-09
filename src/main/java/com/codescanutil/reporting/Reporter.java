package com.codescanutil.reporting;

import com.codescanutil.model.ScanResult;
import com.codescanutil.model.Severity;

public interface Reporter {
    void report(ScanResult result, Severity minSeverity);
}
