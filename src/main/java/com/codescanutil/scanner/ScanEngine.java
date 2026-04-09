package com.codescanutil.scanner;

import com.codescanutil.model.ScanResult;
import com.codescanutil.rules.Rule;
import com.codescanutil.rules.RuleContext;
import com.codescanutil.rules.RuleRegistry;
import com.github.javaparser.ast.CompilationUnit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

public class ScanEngine {

    private final RuleRegistry registry;
    private final JavaFileParser parser;

    public ScanEngine(RuleRegistry registry) {
        this.registry = registry;
        this.parser = new JavaFileParser();
    }

    public ScanResult scan(List<Path> files) {
        ScanResult result = new ScanResult();
        result.setScanStart(Instant.now());

        int scanned = 0;
        for (Path file : files) {
            CompilationUnit cu = parser.parse(file);
            if (cu == null) continue;

            scanned++;
            result.addScannedFile(file);
            try {
                result.addLinesScanned((int) Files.lines(file).count());
            } catch (IOException e) {
                result.addLinesScanned(0);
            }

            RuleContext ctx = new RuleContext(file, cu);
            for (Rule rule : registry.getRules()) {
                rule.apply(ctx);
            }
            result.addFindings(ctx.getFindings());
        }

        result.setFilesScanned(scanned);
        result.setScanEnd(Instant.now());
        return result;
    }
}
