package com.codescanutil.rules;

import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;
import java.util.Set;

public class RuleRegistry {

    private final List<Rule> rules = new ArrayList<>();

    public void loadAllRules(String ruleFilter) {
        Set<String> enabledIds = null;
        if (ruleFilter != null && !ruleFilter.isBlank()) {
            enabledIds = Set.of(ruleFilter.split(","));
        }

        ServiceLoader<Rule> loader = ServiceLoader.load(Rule.class);
        for (Rule rule : loader) {
            if (enabledIds == null || enabledIds.contains(rule.id())) {
                rules.add(rule);
            }
        }
    }

    public List<Rule> getRules() {
        return List.copyOf(rules);
    }

    public int size() {
        return rules.size();
    }
}
