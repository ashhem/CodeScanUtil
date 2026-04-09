package com.codescanutil.rules;

import com.github.javaparser.ast.visitor.VoidVisitorAdapter;

public abstract class AbstractASTRule extends VoidVisitorAdapter<RuleContext> implements Rule {

    @Override
    public void apply(RuleContext ctx) {
        ctx.getCompilationUnit().accept(this, ctx);
    }
}
