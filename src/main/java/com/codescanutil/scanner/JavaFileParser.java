package com.codescanutil.scanner;

import com.github.javaparser.ParseProblemException;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;

import java.io.IOException;
import java.nio.file.Path;

public class JavaFileParser {

    public JavaFileParser() {
        ParserConfiguration config = new ParserConfiguration();
        config.setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
        StaticJavaParser.setConfiguration(config);
    }

    public CompilationUnit parse(Path file) {
        try {
            return StaticJavaParser.parse(file);
        } catch (IOException e) {
            System.err.println("Warning: Could not read " + file + ": " + e.getMessage());
            return null;
        } catch (ParseProblemException e) {
            System.err.println("Warning: Parse error in " + file + ": " + e.getMessage());
            return null;
        }
    }
}
