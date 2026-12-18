// What-if and plan report view (Task 16): tests on the pure model() export, no DOM.
// Run: node --test tests/js/scenario-plan-view.test.mjs
// Fixture tests/js/fixtures/v3/scenario-plan.json holds analysis.scenarios and analysis.plan slices of
// results.json from real runs: the demo with a facility import and -Scenario (fresh), its replay with
// -Plan (withPlan), and the Task 9/11 golden estate (estate). Committed, never rewritten by Pester.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const viewFile = join(here, '..', '..', 'assets', 'report', 'views', 'scenario-plan.js');
const cssFile = join(here, '..', '..', 'assets', 'report', 'views', 'scenario-plan.css');
const view = require(viewFile);
const cases = () => JSON.parse(readFileSync(join(here, 'fixtures', 'v3', 'scenario-plan.json'), 'utf8'));
const text = (m) => JSON.stringify(m);
const allEntries = (m) => m.scenarios.list.flatMap((s) => s.affected);

test('every scenario item is labeled simulated, in three separate lists', () => {
  const c = cases();
  for (const k of ['fresh', 'estate']) {
    const m = view.model(c[k]);
    assert.equal(m.scenarios.state, 'ok', k);
    assert.ok(m.scenarios.list.length > 0, k);
    for (const s of m.scenarios.list) {
      assert.equal(s.label, 'simulated', s.id);
      for (const list of ['facts', 'modeled', 'assumptions']) {
        assert.ok(Array.isArray(s[list]), s.id + ' ' + list);
        for (const x of s[list]) assert.equal(x.label, 'simulated', s.id + ' ' + list);
      }
      for (const a of s.affected) {
        assert.equal(a.label, 'simulated', s.id + ' ' + a.nodeId);
        assert.ok(['known', 'possible', 'unknown'].includes(a.impact), a.impact);
        assert.match(a.impactText, /^(Known|Possible|Unknown) impact \(simulated\)$/);
      }
    }
  }
  // The three lists keep their own content: an assumption is never shown as a fact.
  const host = view.model(c.fresh).scenarios.list.find((s) => s.id === 'host-50');
  assert.deepEqual(host.assumptions.map((x) => x.text), ['No other host has spare capacity for its guests']);
  assert.ok(host.facts.every((x) => !/spare capacity/.test(x.text)));
});

test('a cooling entry reads possible with the facility validation note', () => {
  const c = cases();
  for (const [k, id] of [['fresh', 'crac-1'], ['estate', 'crac']]) {
    const s = view.model(c[k]).scenarios.list.find((x) => x.id === id);
    const cooled = s.affected.filter((a) => a.reasons.some((r) => /cools/.test(r)));
    assert.ok(cooled.length > 0, k);
    for (const a of cooled) {
      assert.equal(a.impact, 'possible', k + ' ' + a.nodeId);
      assert.ok(a.reasons.some((r) => /pending facility engineer validation/.test(r)), k + ' ' + a.nodeId);
    }
    assert.equal(s.counts.possible, s.affected.filter((a) => a.impact === 'possible').length);
  }
});

test('no percent strings anywhere in the model', () => {
  const c = cases();
  for (const k of Object.keys(c).filter((x) => x !== '_about')) assert.doesNotMatch(text(view.model(c[k])), /%/, k);
  assert.doesNotMatch(readFileSync(viewFile, 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, ''), /'[^'\n]*%[^'\n]*'/);
});

// Closure states as Get-VsatPlanClosure writes them (82-Plan.ps1), on the first estate item.
function withClosure(state, reason) {
  const c = cases().estate;
  const it = c.analysis.plan.items[0];
  c.analysis.plan.closure = { status: 'checked', planId: c.analysis.plan.planId, planCreatedUtc: '2026-12-15T09:00:00Z', counts: { closed: state === 'closed' ? 1 : 0, open: state === 'open' ? 1 : 0, unsupported: state === 'unsupported' ? 1 : 0 },
    items: [{ itemId: it.itemId, ruleId: it.ruleId, assetId: it.assetId, state, reason, detail: [reason ? it.ruleId + ': ' + reason : it.ruleId + ': PASS on evidence collected 2026-12-16T08:00:00Z'] }] };
  return view.model(c).plan.items[0];
}

test('no plan item reads validated or fixed before a closure from fresh evidence', () => {
  const c = cases();
  const claim = /\bvalidated\b|\bfixed\b|\bresolved\b|\bremediated\b/i;
  const open = [view.model(c.fresh), view.model(c.withPlan), view.model(c.estate)].flatMap((m) => m.plan.items);
  open.push(withClosure('open', 'stale-evidence'), withClosure('open', 'absent-evidence'), withClosure('open', 'applicability-changed'), withClosure('open', 'still-failing'), withClosure('unsupported', 'unsupported-change'));
  for (const it of open) {
    assert.notEqual(it.closure.state, 'closed', it.itemId);
    assert.doesNotMatch(text(it), claim, it.itemId);
    assert.doesNotMatch(it.status, /closed/i, it.itemId);
  }
  // A simulated PASS is never a bare PASS.
  const pass = open.filter((it) => it.after === 'PASS');
  assert.ok(pass.length > 0);
  for (const it of pass) assert.equal(it.afterText, 'PASS (simulated)');
  const stale = withClosure('open', 'stale-evidence');
  assert.match(stale.closure.text, /not collected after the plan/);
  const closed = withClosure('closed', null);
  assert.equal(closed.closure.state, 'closed');
  assert.match(closed.status, /^Closed/);
  assert.match(closed.closure.text, /collected after the plan/);
});

test('closure: not requested without -Plan, checked with it', () => {
  const c = cases();
  const f = view.model(c.fresh).plan;
  assert.equal(f.closure.state, 'not-requested');
  assert.match(f.closure.text, /-Plan/);
  for (const it of f.items) { assert.equal(it.closure.state, 'not-requested'); assert.match(it.status, /^Proposed/); }
  const w = view.model(c.withPlan).plan;
  assert.equal(w.closure.state, 'checked');
  assert.deepEqual(w.closure.counts, c.withPlan.analysis.plan.closure.counts);
  for (const it of w.items) { assert.equal(it.closure.state, 'open'); assert.equal(it.closure.reason, 'still-failing'); assert.ok(it.closure.detail.length > 0); }
});

test('plan items carry before and after, residual, unassessed, dependency risks and weights', () => {
  const c = cases();
  const est = view.model(c.estate).plan;
  const vault = est.items[0];
  assert.equal(vault.before, 'FAIL');
  assert.equal(vault.applicability, 'applicable');
  assert.deepEqual(vault.risks.map((r) => r.kind).sort(), ['backup-path-cut', 'change-window']);
  const cut = vault.risks.find((r) => r.kind === 'backup-path-cut');
  assert.match(cut.title, /backup path/i);
  assert.match(cut.detail, /allow -> deny/);
  assert.ok(Array.isArray(vault.residual) && Array.isArray(vault.unassessed));
  // Weights table: one row per input, the plan's weights, the item's inputs and the item's score.
  assert.deepEqual(est.weights.map((w) => [w.key, w.weight]), Object.entries(c.estate.analysis.plan.weights));
  for (const it of view.model(c.fresh).plan.items) {
    const src = c.fresh.analysis.plan.items.find((x) => x.itemId === it.itemId);
    assert.deepEqual(it.inputs.map((x) => [x.key, x.value]), Object.entries(src.inputs));
    assert.equal(it.inputs.reduce((s, x) => s + x.weight * x.value, 0), src.score);
    assert.equal(it.unknownInputs.join(','), src.unknownInputs.join(','));
  }
  const na = view.model(c.fresh).plan.items.find((it) => it.applicability === 'not-applicable');
  assert.match(na.applicabilityText, /precondition/i);
  assert.equal(na.afterText, 'FAIL (simulated)');
});

test('each half has its own absent, error and empty state', () => {
  const c = cases();
  const none = view.model({});
  assert.equal(none.scenarios.state, 'absent');
  assert.match(none.scenarios.message, /-Scenario/);
  assert.equal(none.plan.state, 'absent');
  assert.equal(view.model(null).plan.state, 'absent');
  const planOnly = view.model(c.withPlan);
  assert.equal(planOnly.scenarios.state, 'absent');
  assert.equal(planOnly.plan.state, 'ok');
  const err = view.model({ analysis: { scenarios: { status: 'error', error: 'scenario boom' }, plan: { status: 'error', error: 'plan boom' } } });
  assert.equal(err.scenarios.state, 'error');
  assert.match(err.scenarios.message, /scenario boom/);
  assert.equal(err.plan.state, 'error');
  assert.match(err.plan.message, /plan boom/);
  const empty = view.model({ analysis: { plan: { format: 'vsat-plan/1', label: 'simulated', items: [], weights: c.fresh.analysis.plan.weights, closure: { status: 'not-requested' } } } });
  assert.equal(empty.plan.state, 'empty');
  assert.equal(view.model({ analysis: { scenarios: { format: 'vsat-scenarios/1', scenarios: [] } } }).scenarios.state, 'empty');
});

test('plan.csv from the report matches the columns of ConvertTo-VsatPlanCsv', () => {
  const ps = readFileSync(join(here, '..', '..', 'src', '82-Plan.ps1'), 'utf8');
  const cols = ps.match(/\$cols = @\(([^)]*)\)/)[1].match(/'([^']+)'/g).map((s) => s.slice(1, -1));
  assert.deepEqual(view.PLAN_COLUMNS, cols);
  const plan = cases().withPlan.analysis.plan;
  const csv = view.planCsv(plan);
  const lines = csv.replace(/^﻿/, '').trimEnd().split('\r\n');
  assert.equal(lines[0], cols.map((x) => '"' + x + '"').join(','));
  assert.equal(lines.length, plan.items.length + 1);
  assert.match(lines[1], /"still-failing"$/);
  assert.match(lines[1], /"True"/);
  const evil = view.planCsv({ items: [{ rank: 1, itemId: '=cmd', impact: { dependencyRisks: [] } }] });
  assert.match(evil, /"'=cmd"/);
  assert.equal(JSON.parse(view.planJson(plan)).planId, plan.planId);
});

test('no over-claim, no em dash, ASCII only, no HTML parsing or links out', () => {
  const c = cases();
  const claim = /\bdetects\b|detection coverage|\bcertif|\bcompliant\b/i;
  const src = readFileSync(viewFile, 'utf8') + readFileSync(cssFile, 'utf8');
  assert.doesNotMatch(src, claim);
  assert.doesNotMatch(src, /[^\x00-\x7f]/);
  assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|https?:\/\//);
  for (const k of Object.keys(c).filter((x) => x !== '_about')) {
    const t = text(view.model(c[k]));
    assert.doesNotMatch(t, claim, k);
    assert.doesNotMatch(t, /—/, k);
  }
});
