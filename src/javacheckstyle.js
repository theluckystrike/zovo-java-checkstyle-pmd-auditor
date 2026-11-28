'use strict';
// Offline static parser and security/hygiene auditor for checkstyle.xml, checkstyle-suppressions.xml, pmd.xml and spotbugs-exclude.xml.

const SECURITY_RULE_RE = /(SQL_INJECTION|XSS|XXE|COMMAND_INJECTION|HARDCODED_PASSWORD|HardCodedCryptoKey|InsecureCryptoIv|AvoidUsingHardCodedIP|PATH_TRAVERSAL|LDAP_INJECTION|XML_DECODER|OBJECT_DESERIALIZATION|DM_EXIT|DMI_HARDCODED_ABSOLUTE_FILENAME|SECURITY|CIPHER_INTEGRITY|UNENCRYPTED_SOCKET)/i;
const BROAD_MATCH_RE = /^(\.\*|\.\+|\^\.\*\$|~\.\*|\*|\*\*|.*\/\*)$/;
const ABS_USER_PATH_RE = /(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/;
const HTTP_DTD_RE = /http:\/\/(checkstyle\.|pmd\.|www\.puppycrawl\.com)/i;

function parseAttrs(str) {
  const out = {};
  const re = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(str))) {
    out[m[1]] = m[2] !== undefined ? m[2] : m[3];
  }
  return out;
}

function lineAtOffset(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base.includes('suppression') || /<suppressions\b/i.test(text)) return 'Checkstyle Suppressions XML';
  if (base.includes('spotbugs') || /<FindBugsFilter\b/i.test(text)) return 'SpotBugs Filter XML';
  if (base.includes('pmd') || /<ruleset\b/i.test(text)) return 'PMD Ruleset XML';
  return 'Checkstyle XML';
}

function addFinding(findings, rowFindings, severity, rule, message, line, scope) {
  const item = { severity, rule, message, line, scope };
  findings.push(item);
  rowFindings.push(item);
}

function riskFromFindings(rf) {
  if (rf.some((f) => f.severity === 'error')) return 'error';
  if (rf.some((f) => f.severity === 'warning')) return 'warning';
  return 'ok';
}

function securityLabel(rf) {
  const errs = rf.filter((f) => f.severity === 'error').length;
  const warns = rf.filter((f) => f.severity === 'warning').length;
  if (errs) return `${errs} error${errs > 1 ? 's' : ''}${warns ? `, ${warns} warn` : ''}`;
  if (warns) return `${warns} warning${warns > 1 ? 's' : ''}`;
  return 'ok';
}

function parseCheckstyleXml(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const rules = [];
  const suppressions = [];
  const properties = [];
  const findings = [];
  let rootSeverity = 'error';

  const dtdMatch = text.match(/<!DOCTYPE[^>]+>/i);
  if (dtdMatch && HTTP_DTD_RE.test(dtdMatch[0])) {
    const ln = lineAtOffset(text, dtdMatch.index);
    const rf = [];
    addFinding(findings, rf, 'warning', 'java-insecure-http-dtd', 'Checkstyle DOCTYPE references an insecure http:// DTD URL instead of https://.', ln, 'DOCTYPE');
    const row = {
      index: rows.length, line: ln, name: 'DOCTYPE', scope: 'header', kind: 'property',
      value: dtdMatch[0].slice(0, 90), security: securityLabel(rf), badge: 'DTD', risk: riskFromFindings(rf),
      errorCount: 0, warningCount: 1, raw: dtdMatch[0], findings: rf, attrs: { declaration: dtdMatch[0] },
    };
    rows.push(row);
    properties.push(row);
  }

  const stack = [];
  const tagRe = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9_:-]+)>|<([a-zA-Z0-9_:-]+)([^>]*?)(\/?)>/g;
  let m;
  while ((m = tagRe.exec(text))) {
    if (m[0].startsWith('<!--')) continue;
    if (m[1]) {
      if (m[1] === 'module' && stack.length) stack.pop();
      continue;
    }
    const tag = m[2];
    const attrs = parseAttrs(m[3] || '');
    const selfClose = m[4] === '/';
    const ln = lineAtOffset(text, m.index);

    if (tag === 'module') {
      const name = attrs.name || '(unnamed module)';
      const parent = stack.length ? stack[stack.length - 1] : 'root';
      const rf = [];
      const isSuppress = /Suppression|SuppressWarnings/i.test(name);
      if (name === 'SuppressionCommentFilter' || name === 'SuppressWarningsHolder') {
        addFinding(findings, rf, 'warning', 'java-comment-suppression-filter', `Module "${name}" permits inline source-code suppression comments (e.g. CHECKSTYLE:OFF).`, ln, parent);
      }
      const row = {
        index: rows.length, line: ln, name, scope: parent,
        kind: isSuppress ? 'suppression' : 'rule',
        value: parent === 'root' ? 'root module' : `under ${parent}`,
        security: securityLabel(rf), badge: isSuppress ? 'SUPPRESS' : 'MODULE',
        risk: riskFromFindings(rf),
        errorCount: rf.filter((f) => f.severity === 'error').length,
        warningCount: rf.filter((f) => f.severity === 'warning').length,
        raw: m[0], findings: rf, attrs: { name, parent },
      };
      rows.push(row);
      if (isSuppress) suppressions.push(row);
      else rules.push(row);
      if (!selfClose) stack.push(name);
    } else if (tag === 'property') {
      const pName = attrs.name || '(property)';
      const pVal = attrs.value || '';
      const parent = stack.length ? stack[stack.length - 1] : 'Checker';
      const rf = [];
      if (pName === 'severity') {
        if (parent === 'Checker') rootSeverity = pVal;
        if (/^(ignore|info)$/i.test(pVal)) {
          addFinding(findings, rf, 'error', 'java-severity-ignore', `Property severity="${pVal}" on "${parent}" disables enforcement.`, ln, parent);
        }
      }
      if (pName === 'max') {
        const num = Number(pVal);
        if (parent === 'CyclomaticComplexity' && num > 15) {
          addFinding(findings, rf, 'warning', 'java-lax-threshold', `CyclomaticComplexity max=${num} exceeds recommended enterprise limit (15).`, ln, parent);
        } else if (parent === 'LineLength' && num > 140) {
          addFinding(findings, rf, 'warning', 'java-lax-threshold', `LineLength max=${num} exceeds recommended limit (140).`, ln, parent);
        } else if (parent === 'MethodLength' && num > 150) {
          addFinding(findings, rf, 'warning', 'java-lax-threshold', `MethodLength max=${num} exceeds recommended limit (150).`, ln, parent);
        }
      }
      if (ABS_USER_PATH_RE.test(pVal)) {
        addFinding(findings, rf, 'warning', 'java-hardcoded-abs-path', `Property "${pName}" references a hardcoded user path: ${pVal}`, ln, parent);
      }
      const row = {
        index: rows.length, line: ln, name: pName, scope: parent, kind: 'property',
        value: pVal, security: securityLabel(rf), badge: 'PROP', risk: riskFromFindings(rf),
        errorCount: rf.filter((f) => f.severity === 'error').length,
        warningCount: rf.filter((f) => f.severity === 'warning').length,
        raw: m[0], findings: rf, attrs: { module: parent, name: pName, value: pVal },
      };
      rows.push(row);
      properties.push(row);
    }
  }

  return {
    meta: { format: 'Checkstyle XML', strictMode: rootSeverity },
    rows, rules, suppressions, properties, findings, totalLines: lines.length,
  };
}

function parseCheckstyleSuppressionsXml(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const rules = [];
  const suppressions = [];
  const properties = [];
  const findings = [];

  const re = /<(suppress|suppress-xpath)\b([^>]*)\/?>/gi;
  let m;
  while ((m = re.exec(text))) {
    const attrs = parseAttrs(m[2] || '');
    const ln = lineAtOffset(text, m.index);
    const checks = attrs.checks || attrs.id || '(all)';
    const files = attrs.files || '(all)';
    const rf = [];
    if (BROAD_MATCH_RE.test(files) || BROAD_MATCH_RE.test(checks)) {
      addFinding(findings, rf, 'error', 'java-broad-suppression', `Broad suppression checks="${checks}" files="${files}" disables checks globally.`, ln, 'suppressions');
    }
    if (SECURITY_RULE_RE.test(checks)) {
      addFinding(findings, rf, 'error', 'java-suppressed-security-rule', `Security-sensitive check "${checks}" is suppressed.`, ln, 'suppressions');
    }
    const row = {
      index: rows.length, line: ln, name: checks, scope: files, kind: 'suppression',
      value: `files=${files}${attrs.lines ? ` lines=${attrs.lines}` : ''}`,
      security: securityLabel(rf), badge: 'SUPPRESS', risk: riskFromFindings(rf),
      errorCount: rf.filter((f) => f.severity === 'error').length,
      warningCount: rf.filter((f) => f.severity === 'warning').length,
      raw: m[0], findings: rf, attrs,
    };
    rows.push(row);
    suppressions.push(row);
  }

  return {
    meta: { format: 'Checkstyle Suppressions XML', strictMode: 'suppressions' },
    rows, rules, suppressions, properties, findings, totalLines: lines.length,
  };
}

function parsePmdXml(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const rules = [];
  const suppressions = [];
  const properties = [];
  const findings = [];

  let currentRule = 'ruleset';
  const tagRe = /<!--[\s\S]*?-->|<exclude-pattern>([\s\S]*?)<\/exclude-pattern>|<([a-zA-Z0-9_:-]+)([^>]*?)(\/?)>/g;
  let m;
  while ((m = tagRe.exec(text))) {
    if (m[0].startsWith('<!--')) continue;
    const ln = lineAtOffset(text, m.index);
    if (m[1] !== undefined) {
      const pat = m[1].trim();
      const rf = [];
      if (BROAD_MATCH_RE.test(pat)) {
        addFinding(findings, rf, 'error', 'java-broad-suppression', `PMD <exclude-pattern>${pat}</exclude-pattern> excludes almost all Java source files.`, ln, 'ruleset');
      }
      const row = {
        index: rows.length, line: ln, name: 'exclude-pattern', scope: 'ruleset', kind: 'suppression',
        value: pat, security: securityLabel(rf), badge: 'EXCLUDE', risk: riskFromFindings(rf),
        errorCount: rf.filter((f) => f.severity === 'error').length,
        warningCount: rf.filter((f) => f.severity === 'warning').length,
        raw: m[0], findings: rf, attrs: { pattern: pat },
      };
      rows.push(row);
      suppressions.push(row);
      continue;
    }
    const tag = m[2];
    const attrs = parseAttrs(m[3] || '');
    if (tag === 'rule') {
      const ref = attrs.ref || attrs.name || '(rule)';
      currentRule = ref;
      const row = {
        index: rows.length, line: ln, name: ref, scope: 'ruleset', kind: 'rule',
        value: attrs.message || 'enabled', security: 'ok', badge: 'PMD', risk: 'ok',
        errorCount: 0, warningCount: 0, raw: m[0], findings: [], attrs,
      };
      rows.push(row);
      rules.push(row);
    } else if (tag === 'exclude') {
      const exName = attrs.name || '(excluded)';
      const rf = [];
      if (SECURITY_RULE_RE.test(exName)) {
        addFinding(findings, rf, 'error', 'java-suppressed-security-rule', `PMD security rule "${exName}" is explicitly excluded from "${currentRule}".`, ln, currentRule);
      }
      const row = {
        index: rows.length, line: ln, name: exName, scope: currentRule, kind: 'suppression',
        value: `excluded from ${currentRule}`, security: securityLabel(rf), badge: 'EXCLUDE', risk: riskFromFindings(rf),
        errorCount: rf.filter((f) => f.severity === 'error').length,
        warningCount: rf.filter((f) => f.severity === 'warning').length,
        raw: m[0], findings: rf, attrs: { rule: currentRule, exclude: exName },
      };
      rows.push(row);
      suppressions.push(row);
    } else if (tag === 'property') {
      const pName = attrs.name || '(property)';
      const pVal = attrs.value || '';
      const rf = [];
      if (ABS_USER_PATH_RE.test(pVal)) {
        addFinding(findings, rf, 'warning', 'java-hardcoded-abs-path', `PMD property "${pName}" contains a hardcoded user path.`, ln, currentRule);
      }
      const row = {
        index: rows.length, line: ln, name: pName, scope: currentRule, kind: 'property',
        value: pVal, security: securityLabel(rf), badge: 'PROP', risk: riskFromFindings(rf),
        errorCount: 0, warningCount: rf.length, raw: m[0], findings: rf, attrs,
      };
      rows.push(row);
      properties.push(row);
    }
  }

  return {
    meta: { format: 'PMD Ruleset XML', strictMode: 'ruleset' },
    rows, rules, suppressions, properties, findings, totalLines: lines.length,
  };
}

function parseSpotBugsXml(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const rules = [];
  const suppressions = [];
  const properties = [];
  const findings = [];

  const matchRe = /<Match\b[^>]*>([\s\S]*?)<\/Match>/gi;
  let m;
  while ((m = matchRe.exec(text))) {
    const body = m[1];
    const ln = lineAtOffset(text, m.index);
    const bugM = body.match(/<Bug\b([^>]*)\/?>/i);
    const clsM = body.match(/<Class\b([^>]*)\/?>/i);
    const pkgM = body.match(/<Package\b([^>]*)\/?>/i);
    const bugAttrs = bugM ? parseAttrs(bugM[1]) : {};
    const clsAttrs = clsM ? parseAttrs(clsM[1]) : {};
    const pkgAttrs = pkgM ? parseAttrs(pkgM[1]) : {};
    const bugLabel = bugAttrs.pattern || bugAttrs.category || bugAttrs.code || '(any bug)';
    const target = clsAttrs.name || pkgAttrs.name || '(all classes)';
    const rf = [];
    if (SECURITY_RULE_RE.test(bugLabel)) {
      addFinding(findings, rf, 'error', 'java-suppressed-security-rule', `SpotBugs excludes security bug "${bugLabel}" on "${target}".`, ln, target);
    }
    if (BROAD_MATCH_RE.test(target) || target === '(all classes)') {
      addFinding(findings, rf, 'error', 'java-broad-suppression', `SpotBugs Match excludes "${bugLabel}" across broad target "${target}".`, ln, target);
    }
    const row = {
      index: rows.length, line: ln, name: bugLabel, scope: target, kind: 'suppression',
      value: `target=${target}`, security: securityLabel(rf), badge: 'SPOTBUGS', risk: riskFromFindings(rf),
      errorCount: rf.filter((f) => f.severity === 'error').length,
      warningCount: rf.filter((f) => f.severity === 'warning').length,
      raw: m[0], findings: rf, attrs: { bug: bugLabel, target },
    };
    rows.push(row);
    suppressions.push(row);
  }

  return {
    meta: { format: 'SpotBugs Filter XML', strictMode: 'exclude-filter' },
    rows, rules, suppressions, properties, findings, totalLines: lines.length,
  };
}

function parseJavaQualityConfig(input, fileName = 'checkstyle.xml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const format = detectFormat(fileName, text);
  let res;
  if (format === 'Checkstyle Suppressions XML') res = parseCheckstyleSuppressionsXml(text);
  else if (format === 'SpotBugs Filter XML') res = parseSpotBugsXml(text);
  else if (format === 'PMD Ruleset XML') res = parsePmdXml(text);
  else res = parseCheckstyleXml(text);

  const findingErrors = res.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = res.findings.filter((f) => f.severity === 'warning').length;
  const hygieneItems = res.rows.filter((r) => r.errorCount > 0 || r.warningCount > 0);
  return {
    ...res,
    hygieneItems,
    stats: {
      rowCount: res.rows.length,
      ruleCount: res.rules.length,
      suppressionCount: res.suppressions.length,
      propertyCount: res.properties.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Java Checkstyle & PMD Security Audit', ''];
  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName} (${parsed.meta.format})`);
    out.push(`- Rules: ${parsed.stats.ruleCount} | Suppressions: ${parsed.stats.suppressionCount} | Properties: ${parsed.stats.propertyCount}`);
    out.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`, '');
    if (!parsed.findings.length) {
      out.push('No security-suppression or hygiene findings detected.', '');
    } else {
      out.push('| Severity | Rule | Scope | Line | Message |');
      out.push('| --- | --- | --- | ---: | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# Java Checkstyle & PMD Config Diff',
    '',
    `- Baseline: \`${leftName}\` (${left.meta.format}, ${left.stats.ruleCount} rules, ${left.stats.findingErrors} errors)`,
    `- Target: \`${rightName}\` (${right.meta.format}, ${right.stats.ruleCount} rules, ${right.stats.findingErrors} errors)`,
    '',
  ];
  const lMap = new Map(left.rows.map((r) => [`${r.kind}:${r.scope}:${r.name}`, r]));
  const rMap = new Map(right.rows.map((r) => [`${r.kind}:${r.scope}:${r.name}`, r]));
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  out.push('| Item | Status | Baseline | Target |');
  out.push('| --- | --- | --- | --- |');
  for (const k of keys) {
    const a = lMap.get(k);
    const b = rMap.get(k);
    if (a && !b) out.push(`| \`${k}\` | REMOVED | ${a.value} | — |`);
    else if (!a && b) out.push(`| \`${k}\` | ADDED | — | ${b.value} |`);
    else if (a.value !== b.value) out.push(`| \`${k}\` | CHANGED | ${a.value} | ${b.value} |`);
  }
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Java Checkstyle & PMD Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Rules: ${parsed.stats.ruleCount} | Suppressions: ${parsed.stats.suppressionCount} | Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`,
    '',
    '| Name | Scope | Kind | Value | Security | Line |',
    '| --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.security} | ${r.line} |`);
  }
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parseJavaQualityConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
