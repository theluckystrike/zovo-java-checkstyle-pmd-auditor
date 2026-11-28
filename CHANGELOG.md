# Changelog

## 0.1.0 - 2026-11-28

- Initial release of Java Checkstyle & PMD Auditor for VS Code and Open VSX.
- Offline parser and security auditor for `checkstyle.xml`, `checkstyle-suppressions.xml`, `pmd.xml`, `pmd-ruleset.xml`, `spotbugs-exclude.xml` and `spotbugs.xml`.
- Detects suppressed OWASP security rules, broad `.*` suppressions, `severity="ignore"` downgrades, inline `SuppressionCommentFilter` loopholes, lax complexity limits, hardcoded user paths and insecure `http://` DTD declarations.
- Includes Zovo Pro tools (1 free try each): Markdown security audit, two-config Markdown diff, and Markdown/CSV inventory export.
