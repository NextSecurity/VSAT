// Evidence and provenance report view (Task 17): tests on the pure model() export, no DOM.
// Run: node --test tests/js/evidence-view.test.mjs
// Fixture tests/js/fixtures/v3/evidence.json holds, per case, the provenance, evidenceManifest, verify
// and status slices of results.json from real runs of vsat.ps1 (demo, signed replay, -VerifyEvidence
// with and without -TrustedSigners, the frozen 2.8 package). It is committed, never rewritten by Pester.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const viewFile = join(here, '..', '..', 'assets', 'report', 'views', 'evidence.js');
const cssFile = join(here, '..', '..', 'assets', 'report', 'views', 'evidence.css');
const view = require(viewFile);
const cases = () => JSON.parse(readFileSync(join(here, 'fixtures', 'v3', 'evidence.json'), 'utf8'));
const text = (m) => JSON.stringify(m);

test('a legacy package shows unverified provenance, with and without a verify run', () => {
  const c = cases();
  for (const k of ['legacyReplay', 'legacyVerify']) {
    const m = view.model(c[k]);
    assert.equal(m.provenance.state, 'legacy-unsigned', k);
    assert.match(m.provenance.title, /unverified provenance/i, k);
    assert.match(m.provenance.text, /not a failure/, k);
    assert.equal(m.manifest, null, k);
  }
  assert.equal(view.model(c.legacyVerify).signature.state, 'absent');
});

test('a signature line never appears without verify data', () => {
  const c = cases();
  for (const k of ['fresh', 'replay', 'legacyReplay']) {
    const m = view.model(c[k]);
    assert.equal(m.signature, null, k);
    assert.equal(m.verified, false, k);
  }
  // Provenance that claims a signature, with no verify report: no signature, no fingerprint.
  const forged = { provenance: { state: 'signed', signature: 'trusted', signerFingerprint: 'SHA256:forged', signedUtc: '2026-01-01T00:00:00Z' } };
  const m = view.model(forged);
  assert.equal(m.signature, null);
  assert.notEqual(m.provenance.state, 'signed');
  assert.doesNotMatch(text(m), /forged|trusted signer/i);
});

test('trusted and self-asserted come from verify.json, and self-asserted is not trusted', () => {
  const c = cases();
  const t = view.model(c.trusted);
  assert.equal(t.signature.state, 'trusted');
  assert.equal(t.signature.tone, 'ok');
  assert.equal(t.provenance.state, 'signed');
  assert.equal(t.outcome, 'trusted');
  const s = view.model(c.selfAsserted);
  assert.equal(s.signature.state, 'self-asserted');
  assert.notEqual(s.signature.tone, 'ok');
  assert.match(s.signature.title, /not trusted/);
  assert.match(s.provenance.title, /not trusted/);
  for (const m of [t, s]) {
    const time = m.signature.rows.find((r) => r[0] === 'Signing time');
    assert.match(time[1], /signing time asserted by signer/);
    assert.ok(m.signature.rows.some((r) => r[0] === 'Key fingerprint' && /^SHA256:/.test(r[1])));
  }
});

test('unsigned is not a failure', () => {
  const c = cases();
  const u = view.model(c.unsigned);
  assert.equal(u.signature.state, 'absent');
  assert.equal(u.signature.tone, 'info');
  assert.match(u.signature.text, /not a failure/);
  assert.equal(u.integrity.tone, 'ok');
  assert.match(view.model(c.replay).provenance.text, /not a failure/);
});

test('signature and assessment completeness are separate', () => {
  const c = cases();
  for (const k of ['trusted', 'selfAsserted', 'unsigned']) {
    const m = view.model(c[k]);
    assert.equal(m.assessment.status, c[k].verify.assessmentStatus, k);
    assert.ok(m.assessment.status.length > 0, k);
    assert.ok(!m.signature.rows.some((r) => r[1] === m.assessment.status), k);
  }
  assert.match(view.model(c.trusted).statement, /says nothing about whether the assessment is complete/);
});

test('a replay shows the package digests as not checked; a verify run shows them checked', () => {
  const c = cases();
  const r = view.model(c.replay);
  assert.equal(r.manifest.source, 'unchecked');
  assert.match(r.manifest.sourceText, /Not checked/);
  assert.deepEqual(r.manifest.digests.map((d) => d.key), ['rawEvidence', 'normalizedFacts', 'results', 'catalog', 'rules']);
  for (const d of r.manifest.digests) {
    assert.match(d.value, /^[0-9a-f]{64}$/, d.key);
    assert.equal(d.check, 'not checked in this run');
  }
  assert.ok(r.manifest.files.length > 0);
  const t = view.model(c.trusted);
  assert.equal(t.manifest.source, 'checked');
  assert.equal(t.manifest.digests.find((d) => d.key === 'rawEvidence').check, 'matches the zipped file');
  assert.match(t.manifest.digests.find((d) => d.key === 'normalizedFacts').check, /^recomputed: (same|differs)$/);
  // The trusted case checks the signed replay's package, made from the evidence the replay case read.
  const nf = (m) => m.manifest.digests.find((d) => d.key === 'normalizedFacts').value;
  assert.equal(nf(t), nf(r));
});

test('a fresh run points to evidence-manifest.json and -VerifyEvidence', () => {
  const m = view.model(cases().fresh);
  assert.equal(m.provenance.state, 'fresh');
  assert.equal(m.manifest, null);
  assert.match(m.provenance.text, /evidence-manifest\.json/);
  assert.match(m.provenance.text, /-VerifyEvidence/);
  assert.equal(view.model(null).provenance.state, 'fresh');
});

test('failures, sign-offs, lineage and unreadable manifests', () => {
  const em = {
    format: 'vsat-evidence-manifest/1', digests: {}, files: [],
    collectionFailures: [{ collector: 'nsx', endpoint: 'nsx01', status: 'denied', error: '<b>403</b>' }],
    signoffs: [{ ruleId: 'VC-SSO-POLICY', asset: 'name:vc01*', reviewer: 'auditor1', decision: 'satisfied', dateUtc: '2026-10-01', evidenceRef: 'EVD-12' }],
    parent: { manifestSha256: 'a'.repeat(64), redactionMethod: 'consistent pseudonyms (Get-VsatRedactedCopy)' }
  };
  const m = view.model({ provenance: { state: 'manifest-unsigned' }, evidenceManifest: em });
  assert.equal(m.manifest.failures[0].error, '<b>403</b>');
  assert.equal(m.manifest.signoffs[0].reviewer, 'auditor1');
  assert.equal(m.manifest.parent.manifestSha256, 'a'.repeat(64));
  const bad = view.model({ provenance: { state: 'manifest-unsigned' }, evidenceManifest: { status: 'unreadable', note: 'x' } });
  assert.equal(bad.manifest.source, 'unreadable');
  const inv = view.model({ verify: { format: 'vsat-verify/1', outcome: 'invalid', integrity: { state: 'failed', problems: [{ code: 'digest-mismatch', detail: 'results.json' }] }, signature: { state: 'invalid', reason: 'bad' } } });
  assert.equal(inv.integrity.tone, 'bad');
  assert.equal(inv.signature.tone, 'bad');
  assert.equal(inv.integrity.problems[0].code, 'digest-mismatch');
});

test('verify commands stay equal to docs/usage.md "Signing and verifying evidence"', () => {
  const doc = readFileSync(join(here, '..', '..', 'docs', 'usage.md'), 'utf8');
  const start = doc.indexOf('## Signing and verifying evidence');
  assert.ok(start >= 0);
  const next = doc.indexOf('\n## ', start + 3);
  const section = doc.slice(start, next < 0 ? undefined : next);
  const m = view.model(cases().fresh);
  assert.equal(m.howTo.commands.length, 2);
  for (const c of m.howTo.commands) assert.ok(section.includes(c.command), c.command);
});

test('no over-claim, no em dash, no HTML parsing', () => {
  const c = cases();
  const claim = /\bdetects\b|detection coverage|\bcertif|\bcompliant\b/i;
  const src = readFileSync(viewFile, 'utf8') + readFileSync(cssFile, 'utf8');
  assert.doesNotMatch(src, claim);
  assert.doesNotMatch(src, /\u2014/);
  assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|https?:\/\//);
  for (const k of Object.keys(c)) {
    const t = text(view.model(c[k]));
    assert.doesNotMatch(t, claim, k);
    assert.doesNotMatch(t, /\u2014/, k);
  }
});
