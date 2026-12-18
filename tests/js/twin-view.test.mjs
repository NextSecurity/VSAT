// Dependency twin report view (Task 8): tests on the pure model() export, no DOM.
// Run: node --test tests/js/twin-view.test.mjs
// Fixture tests/js/fixtures/v3/twin.json = { analysis: { twin: <projection> } } for site A: the site-a
// evidence of tests/Twin.Tests.ps1 (Get-SiteEvidence 'site-a'), New-VsatTwin, Get-VsatTwinProjection,
// ConvertTo-VsatJson. It is committed, never rewritten by Pester.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const file = join(here, '..', '..', 'assets', 'report', 'views', 'twin.js');
const view = require(file);
const fixture = () => JSON.parse(readFileSync(join(here, 'fixtures', 'v3', 'twin.json'), 'utf8'));

function small(extra) {
  // A three-node twin with one declared edge, for cases site A does not hold.
  const n = (id, kind, status) => ({ id, kind, name: id, site: null, zone: null, criticality: null, status, confidence: status, sourceRecordId: null, collectedUtc: null, validUntil: null, owner: null });
  const twin = {
    status: 'ok', label: 'L', sites: [], redundancyGroups: [], services: [], gaps: [], conflicts: [], truncated: false,
    nodes: [n('h1', 'host', 'observed'), n('b1', 'bmc', 'imported'), n('p1', 'pdu', 'imported')],
    edges: [
      { id: 'E-1', source: 'h1', target: 'b1', kind: 'depends-on', status: 'declared', confidence: 'imported', sourceRecordId: 'r1', collectedUtc: null, validUntil: null, owner: 'o', relationship: 'depends|h1|b1' },
      { id: 'E-2', source: 'p1', target: 'h1', kind: 'feeds-power', status: 'imported', confidence: 'imported', sourceRecordId: 'r2', collectedUtc: null, validUntil: null, owner: 'o', relationship: 'feeds-power|p1|h1' }
    ],
    totals: { nodes: 3, edges: 2, gaps: 0, conflicts: 0, twinTruncated: false }, shown: { nodes: 3, edges: 2 }
  };
  return { analysis: { twin: Object.assign(twin, extra || {}) } };
}

test('model has four states: absent, error, empty and ok', () => {
  assert.equal(view.model(null).state, 'absent');
  assert.equal(view.model({ analysis: {} }).state, 'absent');
  const err = view.model({ analysis: { twin: { status: 'error', error: 'boom <b>' } } });
  assert.equal(err.state, 'error');
  assert.match(err.message, /boom <b>/);
  assert.equal(view.model({ analysis: { twin: { status: 'ok', nodes: [], edges: [], totals: { nodes: 0, edges: 0 }, shown: { nodes: 0, edges: 0 } } } }).state, 'empty');
  const m = view.model(fixture());
  assert.equal(m.state, 'ok');
  assert.equal(m.nodes.length, 122);
  assert.equal(m.edges.length, 115);
});

test('every filter reduces the edge list', () => {
  const all = view.model(fixture()).edges.length;
  const cases = [
    { site: 'site-a' }, { zone: 'Web' }, { service: 'import:svc:svc-erp' },
    { kind: 'feeds-power' }, { status: 'imported' }, { status: 'unknown' }
  ];
  for (const f of cases) {
    const m = view.model(fixture(), f);
    assert.ok(m.edges.length > 0 && m.edges.length < all, JSON.stringify(f) + ' gave ' + m.edges.length);
    if (f.kind) assert.ok(m.edges.every((e) => e.kind === f.kind));
    if (f.status) assert.ok(m.edges.every((e) => e.status === f.status));
  }
});

test('filter options come from the data, with a Not set choice for missing site and zone', () => {
  const o = view.model(fixture()).options;
  assert.deepEqual(o.statuses.map((x) => x.value), ['observed', 'imported', 'declared', 'unknown']);
  assert.ok(o.sites.some((x) => x.value === 'site-a'));
  assert.ok(o.sites.some((x) => x.value === view.NONE && x.label === 'Not set'));
  assert.ok(o.zones.some((x) => x.value === 'DMZ'));
  assert.deepEqual(o.services.map((x) => x.value), ['import:svc:svc-erp', 'import:svc:svc-web']);
  assert.ok(o.kinds.some((x) => x.value === 'managed-by'));
  const none = view.model(fixture(), { zone: view.NONE });
  assert.ok(none.nodes.some((n) => n.zone === null));
});

test('the service filter follows what the service depends on, with power and cooling reversed', () => {
  const m = view.model(fixture(), { service: 'import:svc:svc-erp' });
  const ids = new Set(m.nodes.map((n) => n.id));
  assert.ok(ids.has('import:svc:svc-erp'));
  assert.ok(ids.has('unknown:import:nb-devices:ldap-01'));
  assert.ok(!ids.has('import:svc:svc-web'));
  const s = view.model(small(), { service: 'h1' });
  // h1 depends on b1; p1 feeds power to h1, so p1 is a provider of h1 too.
  assert.deepEqual([...new Set(s.nodes.map((n) => n.id))].sort(), ['b1', 'h1', 'p1']);
  assert.equal(view.model(small(), { service: 'b1' }).nodes.length, 1);
});

test('unknown edges are dashed and say unknown in text', () => {
  const m = view.model(fixture());
  const unk = m.edges.filter((e) => e.status === 'unknown');
  assert.equal(unk.length, 2);
  for (const e of unk) { assert.equal(e.dashed, true); assert.equal(e.label, 'unknown'); }
  assert.ok(m.edges.filter((e) => e.status !== 'unknown').every((e) => e.dashed === false && e.label !== 'unknown'));
  const d = view.model(small()).edges.find((e) => e.id === 'E-1');
  assert.equal(d.status, 'declared');
  assert.equal(d.dashed, false);
  assert.equal(d.label, 'declared');
});

test('missing dependencies, conflicts and merges are flagged in text', () => {
  const m = view.model(fixture());
  const miss = m.nodes.find((n) => n.id === 'unknown:import:nb-devices:ldap-01');
  assert.equal(miss.missing, true);
  assert.match(miss.note, /missing dependency/);
  assert.match(miss.note, /import:svc:svc-erp/);
  assert.match(m.nodes.find((n) => n.id === 'import:nb-devices:sw-1').note, /conflict on serial with import:nb-devices:sw-3/);
  assert.match(m.nodes.find((n) => n.id === 'import:nb-power:pdu-a').note, /merged with import:dcim:dcim-pdu-a \(serial\)/);
  assert.equal(m.nodes.filter((n) => n.missing).length, 2);
});

test('collected time keeps hours and minutes', () => {
  const e = view.model(fixture()).edges.find((x) => x.source === 'import:svc:svc-erp' && x.target === 'unknown:import:nb-devices:ldap-01');
  assert.equal(e.collected, '2026-12-12 08:00 UTC');
});

test('truncation is stated from shown and totals, without percentages', () => {
  const ok = view.model(fixture());
  assert.equal(ok.truncated, false);
  assert.deepEqual(ok.notices, []);
  const t = view.model(small({ truncated: true, totals: { nodes: 9000, edges: 20000, gaps: 1500, conflicts: 3, twinTruncated: true }, shown: { nodes: 3, edges: 2 } }));
  assert.equal(t.truncated, true);
  const text = t.notices.join(' ');
  assert.match(text, /3 of 9,000 nodes/);
  assert.match(text, /2 of 20,000 edges/);
  assert.match(text, /0 of 1,500 gaps/);
  assert.match(text, /twin\.json/);
  assert.match(text, /limit/);
  assert.doesNotMatch(text, /%/);
});

test('layout is deterministic: consumers left of what they depend on', () => {
  const a = view.model(small()), b = view.model(small());
  assert.deepEqual(a.nodes.map((n) => [n.id, n.layer, n.row]), b.nodes.map((n) => [n.id, n.layer, n.row]));
  const L = Object.fromEntries(a.nodes.map((n) => [n.id, n.layer]));
  assert.ok(L.h1 < L.b1, 'host before its bmc');
  assert.ok(L.h1 < L.p1, 'host before the pdu that powers it');
  const m = view.model(fixture());
  assert.ok(m.draw, 'site A fits under the graph cap');
  assert.equal(view.model(fixture()).graphMax, view.GRAPH_MAX);
});

test('the view file uses no HTML parsing, dynamic code or network APIs', () => {
  const src = readFileSync(file, 'utf8');
  assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|fetch\(|XMLHttpRequest|localStorage/);
  assert.doesNotMatch(src, /\u2014/);
});
