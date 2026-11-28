'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseJavaQualityConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/javacheckstyle');
const { JavaCheckstyleViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleCheckstyle = fs.readFileSync(path.join(__dirname, '..', 'samples', 'checkstyle.xml'), 'utf8');
const samplePmd = fs.readFileSync(path.join(__dirname, '..', 'samples', 'pmd.xml'), 'utf8');
const sampleSpotBugs = fs.readFileSync(path.join(__dirname, '..', 'samples', 'spotbugs-exclude.xml'), 'utf8');

describe('Java Checkstyle & PMD Auditor parser and security checks', () => {
  it('parses sample checkstyle.xml with modules, properties and hygiene findings', () => {
    const parsed = parseJavaQualityConfig(sampleCheckstyle, 'checkstyle.xml');
    assert.equal(parsed.meta.format, 'Checkstyle XML');
    assert.ok(parsed.stats.ruleCount >= 4);
    assert.ok(parsed.stats.suppressionCount >= 2);
    assert.ok(parsed.stats.findingErrors >= 1);
    assert.ok(parsed.stats.findingWarnings >= 4);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('java-insecure-http-dtd'));
    assert.ok(rules.has('java-hardcoded-abs-path'));
    assert.ok(rules.has('java-lax-threshold'));
    assert.ok(rules.has('java-comment-suppression-filter'));
    assert.ok(rules.has('java-severity-ignore'));
  });

  it('parses sample pmd.xml and flags broad exclude-pattern and excluded security rules', () => {
    const parsed = parseJavaQualityConfig(samplePmd, 'pmd.xml');
    assert.equal(parsed.meta.format, 'PMD Ruleset XML');
    assert.equal(parsed.stats.ruleCount, 2);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('java-broad-suppression'));
    assert.ok(rules.has('java-suppressed-security-rule'));
  });

  it('parses sample spotbugs-exclude.xml and flags SQL injection and hardcoded password exclusions', () => {
    const parsed = parseJavaQualityConfig(sampleSpotBugs, 'spotbugs-exclude.xml');
    assert.equal(parsed.meta.format, 'SpotBugs Filter XML');
    assert.equal(parsed.stats.suppressionCount, 2);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('java-suppressed-security-rule'));
    assert.ok(rules.has('java-broad-suppression'));
  });

  it('parses checkstyle-suppressions.xml and flags broad suppression', () => {
    const xml = '<suppressions><suppress checks=".*" files=".*"/></suppressions>';
    const parsed = parseJavaQualityConfig(xml, 'checkstyle-suppressions.xml');
    assert.equal(parsed.meta.format, 'Checkstyle Suppressions XML');
    assert.ok(parsed.findings.some((f) => f.rule === 'java-broad-suppression'));
  });

  it('reports zero findings on strict checkstyle.xml', () => {
    const clean = [
      '<?xml version="1.0"?>',
      '<!DOCTYPE module PUBLIC "-//Checkstyle//DTD Checkstyle Configuration 1.3//EN" "https://checkstyle.org/dtds/configuration_1_3.dtd">',
      '<module name="Checker">',
      '  <property name="severity" value="error"/>',
      '  <module name="LineLength"><property name="max" value="120"/></module>',
      '  <module name="TreeWalker"><module name="UnusedImports"/></module>',
      '</module>',
    ].join('\n');
    const parsed = parseJavaQualityConfig(clean, 'checkstyle.xml');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseJavaQualityConfig(sampleCheckstyle, 'checkstyle.xml');
    const vm = new JavaCheckstyleViewModel(parsed, 'checkstyle.xml', sampleCheckstyle.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount < vm.totalCount());
    const tCount = vm.setFilter({ text: 'CyclomaticComplexity' });
    assert.ok(tCount >= 1);
    const d = vm.detail(0);
    assert.ok(d && d.name);
  });

  it('generates audit, diff, inventory markdown and csv reports', () => {
    const p1 = parseJavaQualityConfig(sampleCheckstyle, 'checkstyle.xml');
    const p2 = parseJavaQualityConfig(samplePmd, 'pmd.xml');
    const audit = buildAuditMarkdown([{ fileName: 'checkstyle.xml', parsed: p1 }]);
    assert.match(audit, /Java Checkstyle & PMD Security Audit/);
    assert.match(audit, /java-severity-ignore/);
    const diff = buildDiffMarkdown('checkstyle.xml', p1, 'pmd.xml', p2);
    assert.match(diff, /Java Checkstyle & PMD Config Diff/);
    const invMd = buildInventoryMarkdown(p1, 'checkstyle.xml');
    assert.match(invMd, /Java Checkstyle & PMD Inventory/);
    const invCsv = buildInventoryCsv(p1);
    assert.match(invCsv, /^name,scope,kind,value,security,risk,line/m);
  });

  it('builds strict CSP editor HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'a.js', styleUri: 'a.css', title: 'checkstyle.xml', nonce: 'abc123' });
    assert.match(html, /default-src 'none'/);
    assert.match(html, /script-src 'nonce-abc123'/);
    assert.match(csp('vscode-webview://x', 'n1'), /style-src vscode-webview:\/\/x 'nonce-n1'/);
  });
});
