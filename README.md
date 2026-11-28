# Java Checkstyle & PMD Auditor for VS Code

Inspect `checkstyle.xml`, `checkstyle-suppressions.xml`, `pmd.xml`, `pmd-ruleset.xml`, `spotbugs-exclude.xml` and `spotbugs.xml` files in VS Code with zero network calls. Java static-analysis XML configs often hide suppressed OWASP security rules (`SQL_INJECTION`, `XXE`, `HardCodedCryptoKey`, `AvoidUsingHardCodedIP`), `severity="ignore"` downgrades, broad `.*` file suppressions, inline `SuppressionCommentFilter` bypasses, lax complexity thresholds and insecure `http://` DTD links. This extension parses Checkstyle, PMD and SpotBugs XML configs statically in plain JavaScript without running Maven, Gradle or cloud services.

![Java Checkstyle & PMD Auditor showing rules, suppressions, properties and security findings](https://github.com/theluckystrike/zovo-java-checkstyle-pmd-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Checkstyle configuration and suppression files (`checkstyle.xml`, `checkstyle-suppressions.xml`).
- PMD ruleset files (`pmd.xml`, `pmd-ruleset.xml`).
- SpotBugs exclude filter files (`spotbugs-exclude.xml`, `spotbugs.xml`).

## The free part

- Summary bar: shows XML format, strictness mode, rule count, suppression count, property count and security findings.
- Config table: lists every parsed module, rule, suppression, exclude pattern and property with scope, value and risk status.
- Rules view: lists active Checkstyle modules and PMD ruleset references.
- Suppressions view: lists Checkstyle suppressions, PMD excludes and SpotBugs `<Match>` filters.
- Hygiene & Findings view: flags suppressed security rules, broad `.*` suppressions, `severity="ignore"` properties, inline `SuppressionCommentFilter` loopholes, lax complexity limits, hardcoded user paths and `http://` DTD URLs.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security-suppression and hygiene audit for one XML config or a folder, compare two Checkstyle, PMD or SpotBugs configs in Markdown, or export Markdown and CSV config inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Multi-module Java repositories scatter Checkstyle modules, PMD rule exclusions and SpotBugs `<Match>` blocks across hundreds of XML lines. A local auditor puts active rules, suppressed security checks and severity downgrades on one screen without running a JVM build.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-java-checkstyle-pmd-auditor/](https://vscode.zovo.one/extensions/zovo-java-checkstyle-pmd-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Maven & Gradle Build Viewer](https://open-vsx.org/extension/zovo/zovo-maven-gradle-viewer), [Spring & Quarkus Config View](https://open-vsx.org/extension/zovo/zovo-spring-quarkus-config-viewer), [JAR & Java Class Inspector](https://open-vsx.org/extension/zovo/zovo-jar-viewer).
