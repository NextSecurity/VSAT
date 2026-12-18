// ATT&CK report view (Task 10): tests on the pure model() export, no DOM.
// Run: node --test tests/js/attack-view.test.mjs
// Fixture tests/js/fixtures/v3/attack-coverage.json holds results.attack.coverage from a real demo run
// (catalog and summary whole, techniques trimmed to every non-default state plus two per tactic), the
// rules' attack blocks and the attack-path mapping statuses. Committed, never rewritten by Pester.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const viewFile = join(here, '..', '..', 'assets', 'report', 'views', 'attack.js');
const cssFile = join(here, '..', '..', 'assets', 'report', 'views', 'attack.css');
const view = require(viewFile);
const fixture = () => JSON.parse(readFileSync(join(here, 'fixtures', 'v3', 'attack-coverage.json'), 'utf8'));
const dom = (m, id) => m.domains.find((d) => d.id === id);

test('both domains are present, Enterprise first, with tactic columns in catalog order', () => {
  const f = fixture();
  const m = view.model(f);
  assert.equal(m.state, 'ok');
  assert.deepEqual(m.domains.map((d) => d.label), ['Enterprise', 'ICS']);
  for (const d of m.domains) {
    const cat = f.attack.coverage.catalog.domains[d.id];
    assert.deepEqual(d.tactics.map((t) => t.shortname), cat.tactics.map((t) => t.shortname), d.id);
    assert.ok(d.tactics.every((t) => t.cells.length > 0), d.id);
  }
});

test('706 and 104 come from the fixture and are called catalog size, never coverage', () => {
  const m = view.model(fixture());
  const want = { 'enterprise-attack': 706, 'ics-attack': 104 };
  for (const d of m.domains) {
    const c = d.summary.find((s) => s.key === 'catalogCompleteness');
    assert.equal(c.denominator, want[d.id]);
    assert.equal(c.title, 'Catalog size');
    assert.match(c.label, /^catalog size/);
    assert.match(d.catalogNote, /^Catalog size: .*Catalog size is not coverage\.$/);
  }
  // Any VSAT-written string holding a catalog count also says catalog.
  const own = [];
  for (const d of m.domains) {
    own.push(d.catalogNote, d.review, d.title);
    d.summary.forEach((s) => own.push(s.title + ' ' + s.text));
  }
  for (const s of own) if (/\b(706|104)\b/.test(s)) assert.match(s, /catalog/i, s);
});

test('every measure shows numerator and denominator, and nothing shows a bare percent', () => {
  const m = view.model(fixture());
  for (const d of m.domains) {
    assert.deepEqual(d.summary.map((s) => s.key), ['catalogCompleteness', 'reviewedMappings', 'applicableAssessed', 'unknown']);
    for (const s of d.summary) {
      assert.ok(s.text.startsWith(`${s.numerator.toLocaleString('en-US')} of ${s.denominator.toLocaleString('en-US')}`), s.text);
      assert.ok(s.label.length > 0);
    }
  }
  assert.doesNotMatch(JSON.stringify(m), /\d\s*%/);
});

test('every mapping shown carries its status, and proposed is visible', () => {
  const m = view.model(fixture());
  let n = 0;
  for (const d of m.domains) {
    assert.match(d.review, /^0 of \d+ .* reviewed; \d+ proposed by VSAT/);
    for (const t of d.techniques) for (const x of t.mappings) { n++; assert.equal(x.status, 'proposed', x.id); }
  }
  assert.ok(n > 0);
  // MAP-ICS-* records sit on no edge in the demo: their status comes from the 0-reviewed summary.
  const ics = dom(m, 'ics-attack').techniques.find((t) => t.id === 'T0822');
  assert.equal(ics.mappings[0].status, 'proposed');
  assert.equal(ics.state, 'na');
  // With a reviewed record in the summary and no other source, the view says so instead of guessing.
  const f = fixture();
  f.attack.coverage.summary['ics-attack'].reviewedMappings.numerator = 1;
  const t = dom(view.model(f), 'ics-attack').techniques.find((x) => x.id === 'T0822');
  assert.equal(t.mappings[0].status, 'status not recorded');
});

test('the page statement says configuration audit and no detection validation', () => {
  const m = view.model(fixture());
  assert.match(m.statement, /configuration audit/i);
  assert.match(m.statement, /no detection validation/i);
  for (const d of m.domains) for (const t of d.techniques) assert.match(t.detectionValidation, /^not assessed/);
});

test('cell states are words, and applicable techniques with gaps sort first', () => {
  const m = view.model(fixture());
  const e = dom(m, 'enterprise-attack');
  const words = new Set(e.techniques.map((t) => t.stateText));
  for (const w of ['Controls fail', 'Controls mixed', 'Controls pass', 'Applicability unknown']) assert.ok(words.has(w), w);
  assert.equal(e.legend.reduce((n, l) => n + l.count, 0), e.techniques.length);
  assert.equal(e.gaps[0].applicable > 0, true);
  assert.equal(e.gaps[e.gaps.length - 1].reason, 'no VSAT assessment route');
  for (const g of e.gaps) for (const r of g.rows) { assert.ok(r.gap.owner); assert.equal(r.gap.reason, g.reason); }
  // Sub-techniques are listed under their parent, not as matrix cells.
  const cell = e.tactics.flatMap((t) => t.cells).find((c) => c.id === 'T1078');
  assert.ok(cell.subCount > 0);
  assert.ok(!e.tactics.some((t) => t.cells.some((c) => c.id.startsWith('T1078.'))));
});

test('telemetry requirements name data components and never read as met', () => {
  const e = dom(view.model(fixture()), 'enterprise-attack');
  assert.ok(e.telemetry.length > 0);
  for (const x of e.telemetry) {
    assert.match(x.id, /^DC\d+$/);
    assert.ok(x.name && x.name !== x.id, x.id);
    assert.equal(x.state, 'not evidenced in this run');
  }
});

test('absent and error states', () => {
  assert.equal(view.model(null).state, 'absent');
  assert.equal(view.model({ attack: {} }).state, 'absent');
  const e = view.model({ analysis: { 'attack-coverage': { status: 'error', error: 'boom' } } });
  assert.equal(e.state, 'error');
  assert.match(e.message, /boom/);
});

test('no over-claim, no em dash, no HTML parsing', () => {
  const f = fixture();
  const claim = /\bdetects\b|detection coverage|\bcertif|\bcompliant\b/i;
  const src = readFileSync(viewFile, 'utf8') + readFileSync(cssFile, 'utf8');
  assert.doesNotMatch(src, claim);
  assert.doesNotMatch(src, /—/);
  assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|https?:\/\//);
  // MITRE's own names (for example "Digital Certificates") are catalog data, not VSAT claims:
  // they are the only strings removed before the model is scanned.
  const c = f.attack.coverage;
  const names = new Set([...c.techniques.map((t) => t.name), ...Object.values(c.catalog.dataComponents),
    ...Object.values(c.catalog.domains).flatMap((d) => d.tactics.map((t) => t.name))]);
  const exempt = [...names].filter((n) => claim.test(n));
  assert.ok(exempt.length > 0, 'the fixture holds a catalog name the scan must exempt');
  let text = JSON.stringify(view.model(f));
  for (const n of [...names].sort((a, b) => b.length - a.length)) text = text.split(JSON.stringify(n).slice(1, -1)).join('');
  assert.doesNotMatch(text, claim);
  assert.doesNotMatch(text, /—/);
});
