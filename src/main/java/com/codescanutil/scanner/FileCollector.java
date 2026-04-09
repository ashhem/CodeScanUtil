package com.codescanutil.scanner;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

public class FileCollector {

    public List<Path> collect(List<Path> targets) {
        List<Path> javaFiles = new ArrayList<>();
        for (Path target : targets) {
            if (Files.isRegularFile(target) && target.toString().endsWith(".java")) {
                javaFiles.add(target);
            } else if (Files.isDirectory(target)) {
                collectFromDirectory(target, javaFiles);
            }
        }
        return javaFiles;
    }

    private void collectFromDirectory(Path dir, List<Path> javaFiles) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.filter(Files::isRegularFile)
                .filter(p -> p.toString().endsWith(".java"))
                .forEach(javaFiles::add);
        } catch (IOException e) {
            System.err.println("Warning: Could not scan directory " + dir + ": " + e.getMessage());
        }
    }
}
