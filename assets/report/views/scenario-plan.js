/* VSAT what-if and plan view (v3 Task 16). Reads results.analysis.scenarios (Task 9, present only
 * when the run had -Scenario) and results.analysis.plan (Task 11, closure checked only with -Plan).
 * model(data) is pure (no DOM), so tests/js/scenario-plan-view.test.mjs runs it under node.
 * Security: all data is untrusted. DOM is built with createElement/textContent and an attribute
 * allow-list only; no HTML parsing, no dynamic code, no network, no storage. Downloads are built
 * from the embedded (in a redacted report: redacted) plan, never linked to files beside the report. */
var VsatScenarioPlanView = (function () {
  'use strict';
  const SAFE = /^(?:class|id|role|tabindex|title|scope|type|open|aria-[a-z]+|data-[a-z-]+)$/;
  // Same columns and order as ConvertTo-VsatPlanCsv (src/82-Plan.ps1); a node test keeps them equal.
  const PLAN_COLUMNS = ['rank', 'itemId', 'ruleId', 'assetName', 'assetType', 'workPackage', 'owner', 'changeWindow', 'applicability', 'before', 'after', 'dependencyRisks', 'score', 'unknown', 'confidence', 'closure', 'closureReason'];
  const IMPACT = { known: 'Known', possible: 'Possible', unknown: 'Unknown' };
  const IMPACT_TONE = { known: 'bad', possible: 'warn', unknown: 'neutral' };
  const CATEGORY = { dependency: 'Availability', network: 'Network reach', identity: 'Identity', recovery: 'Recovery', management: 'Management' };
  // Plan ranking inputs, as New-VsatPlan scores them.
  const INPUTS = {
    severity: 'Severity (critical 4, high 3, medium 2, low 1, info 0)',
    criticality: 'Asset criticality (high 3, medium 2, low 1, not set 0)',
    affectedServices: 'Dependent services in the change-window simulation',
    exposure: 'On a blast-radius path (1) or not (0)',
    effort: 'Effort (1, plus 1 when a maintenance window is needed)'
  };
  const APPLICABILITY = {
    applicable: 'Applicable: every precondition holds, so the change was simulated.',
    'not-applicable': 'Not applicable: a precondition does not hold, so the change was not simulated and the rule keeps its result.',
    unknown: 'Unknown: a precondition could not be confirmed or the change cannot be modeled, so the simulated result is UNKNOWN.'
  };
  const CLOSURE = {
    'not-requested': ['Proposed', 'Closure not checked in this run. Run VSAT again after the change with -Plan plan.json to check it.'],
    closed: ['Closed', 'Every validator rule passes on evidence collected after the plan was created.'],
    'stale-evidence': ['Open: stale evidence', 'The validator rules pass, but that evidence was not collected after the plan, so it cannot close the item.'],
    'absent-evidence': ['Open: no evidence', 'This run has no finding for the asset, so nothing shows the change.'],
    'applicability-changed': ['Open: applicability changed', 'The rule version or its applicability changed since the plan was created.'],
    'still-failing': ['Open: still failing', 'A validator rule does not pass in this run.'],
    'unsupported-change': ['Unsupported', 'The item changes facts its template does not define. VSAT does not model that change.'],
    missing: ['Not in the plan file', 'The plan file given with -Plan has no entry for this item.']
  };
  const RISK = {
    'backup-path-cut': 'Cuts a backup path',
    'change-window': 'Unavailable during the change window'
  };

  function str(v) { return v === null || v === undefined ? '' : String(v); }
  function arr(v) { return Array.isArray(v) ? v : []; }
  function obj(v) { return v && typeof v === 'object' && !Array.isArray(v) ? v : null; }
  function when(v) { return str(v).replace('T', ' ').replace(/Z$/, ' UTC'); }
  function factPath(p) { return str(p.fact) + (str(p.key) ? '[' + str(p.key) + ']' : '') + (str(p.path) ? '.' + str(p.path) : ''); }
  function sim(list) { return arr(list).map(function (t) { return { text: str(t), label: 'simulated' }; }); }

  // ------------------------------------------------------------------ model (pure)
  function scenariosOf(S) {
    if (!S) return { state: 'absent', message: 'No scenario file was given for this run, so nothing was simulated. Run VSAT with -Scenario <file> to model the loss of a host, a facility device, a dependency or a control.' };
    if (str(S.status) === 'error') return { state: 'error', message: 'The scenario analysis failed: ' + (str(S.error) || 'no reason recorded') + '. The collection log has the full message; findings and the other pages are not affected.' };
    const list = arr(S.scenarios).map(function (s) {
      s = obj(s) || {};
      const affected = arr(s.affected).map(function (a) {
        a = obj(a) || {};
        const imp = IMPACT[a.impact] ? str(a.impact) : 'unknown';
        return {
          nodeId: str(a.nodeId), name: str(a.name) || str(a.nodeId), nodeKind: str(a.nodeKind), kind: str(a.kind), category: CATEGORY[a.kind] || str(a.kind),
          impact: imp, impactText: IMPACT[imp] + ' impact (simulated)', tone: IMPACT_TONE[imp], label: 'simulated',
          reasons: arr(a.reasons).map(str), alternates: arr(a.alternates).map(str), controls: arr(a.controls).map(str), recovery: arr(a.recovery).map(str),
          redundancy: str(a.redundancy), criticality: str(a.criticality), rto: str(a.rto), rpo: str(a.rpo), rtoGap: str(a.rtoGap)
        };
      });
      const counts = { known: 0, possible: 0, unknown: 0 };
      affected.forEach(function (a) { counts[a.impact]++; });
      return { id: str(s.id), title: str(s.title) || str(s.id), label: 'simulated', truncated: !!s.truncated, counts: counts, affected: affected, facts: sim(s.facts), modeled: sim(s.modeled), assumptions: sim(s.assumptions) };
    });
    const inp = obj(S.inputs) || {};
    return {
      state: list.length ? 'ok' : 'empty',
      message: list.length ? '' : 'The scenario file lists no scenarios.',
      statement: str(S.statement),
      inputs: [['Scenario file sha256', str(inp.scenarioFile)], ['Twin digest', str(inp.twinDigest)], ['Rule pack', str(inp.rulePack)]].filter(function (r) { return r[1]; }),
      list: list
    };
  }

  function closureOf(P, it) {
    const C = obj(P.closure) || {};
    if (str(C.status) !== 'checked') return { state: 'not-requested', reason: '', text: CLOSURE['not-requested'][1], detail: [], status: CLOSURE['not-requested'][0] };
    const c = arr(C.items).map(obj).filter(Boolean).find(function (x) { return str(x.itemId) === str(it.itemId); });
    if (!c) return { state: 'missing', reason: '', text: CLOSURE.missing[1], detail: [], status: CLOSURE.missing[0] };
    const state = ['closed', 'open', 'unsupported'].indexOf(c.state) >= 0 ? str(c.state) : 'open';
    const key = state === 'closed' ? 'closed' : (CLOSURE[c.reason] ? str(c.reason) : 'still-failing');
    return { state: state, reason: str(c.reason), text: CLOSURE[key][1], detail: arr(c.detail).map(str), status: CLOSURE[key][0] };
  }

  function itemOf(P, it, weights) {
    it = obj(it) || {};
    const imp = obj(it.impact) || {};
    const inputs = obj(it.inputs) || {};
    const after = str(imp.after);
    const closure = closureOf(P, it);
    const rb = obj(it.rollbackRef) || {};
    return {
      itemId: str(it.itemId), rank: str(it.rank), ruleId: str(it.ruleId), templateId: str(it.templateId), assetId: str(it.assetId), assetName: str(it.assetName) || str(it.assetId), assetType: str(it.assetType), platform: str(it.platform),
      label: 'simulated', owner: str(it.owner) || 'unknown', recordOwner: arr(it.recordOwner).map(str), workPackage: str(it.workPackage), changeWindow: it.changeWindow === true,
      prerequisites: arr(it.prerequisites).map(str), operationalImpact: str(it.operationalImpact), validation: str(it.validation),
      applicability: str(it.applicability), applicabilityText: APPLICABILITY[it.applicability] || 'Applicability not recorded.', applicabilityReasons: arr(it.applicabilityReasons).map(str),
      preconditions: arr(it.preconditions).map(function (p) { p = obj(p) || {}; return { text: str(p.text), state: str(p.state) }; }),
      patch: arr(it.patch).map(function (p) { p = obj(p) || {}; return { target: factPath(p), before: str(p.before), value: str(p.value) }; }),
      before: str(imp.before), after: after, afterText: (after || 'not recorded') + ' (simulated)',
      observedBefore: str(imp.observedBefore), observedAfter: str(imp.observedAfter),
      residual: arr(imp.residual).map(str), unassessed: arr(imp.unassessed).map(str),
      risks: arr(imp.dependencyRisks).map(function (r) {
        r = obj(r) || {};
        const k = str(r.kind);
        return { kind: k, title: RISK[k] || k, impact: str(r.impact), detail: k === 'backup-path-cut' ? str(r.nodeId) + ' to ' + str(r.target) + ': ' + str(r.before) + ' -> ' + str(r.after) : (IMPACT[r.impact] || 'Unknown') + ' impact (simulated) on ' + str(r.nodeId), reason: str(r.reason) };
      }),
      techniques: arr(imp.techniques).map(function (t) { t = obj(t) || {}; return { id: str(t.id), before: str(t.before), after: str(t.after) }; }),
      inputs: weights.map(function (w) { const v = Number(inputs[w.key]) || 0; return { key: w.key, label: w.label, value: v, weight: w.weight, points: v * w.weight }; }),
      score: str(it.score), unknownInputs: arr(it.unknownInputs).map(str), confidence: str(it.confidence),
      rollback: { text: str(rb.text), workPackage: str(rb.workPackage), patch: arr(rb.patch).map(function (p) { p = obj(p) || {}; return factPath(p) + ' = ' + str(p.value); }) },
      validators: arr(it.validatorIds).map(str), manualSteps: arr(it.manualSteps).map(str),
      closure: closure, status: closure.status
    };
  }

  function planOf(P) {
    if (!P) return { state: 'absent', message: 'This results file has no plan. It was written before VSAT 3, or the plan analysis did not run.' };
    if (str(P.status) === 'error') return { state: 'error', message: 'The plan analysis failed: ' + (str(P.error) || 'no reason recorded') + '. The collection log has the full message; findings and the other pages are not affected.' };
    const W = obj(P.weights) || {};
    const weights = Object.keys(W).map(function (k) { return { key: k, label: INPUTS[k] || k, weight: Number(W[k]) || 0 }; });
    const items = arr(P.items).map(function (it) { return itemOf(P, it, weights); });
    const C = obj(P.closure) || {};
    const checked = str(C.status) === 'checked';
    const cn = obj(C.counts) || {};
    return {
      state: items.length ? 'ok' : 'empty',
      message: items.length ? '' : 'No failing finding in this run has a plan template, so there is nothing to propose.',
      statement: str(P.statement),
      meta: [['Plan ID', str(P.planId)], ['Created', when(P.createdUtc)], ['Rule pack', str(P.rulePack)]].filter(function (r) { return r[1]; }),
      notes: arr(P.notes).map(str),
      weights: weights,
      closure: checked
        ? { state: 'checked', counts: { closed: Number(cn.closed) || 0, open: Number(cn.open) || 0, unsupported: Number(cn.unsupported) || 0 }, text: 'Checked against the plan file ' + str(C.planId) + ' (created ' + when(C.planCreatedUtc) + '). An item closes only when every validator rule passes on evidence collected after that time.' }
        : { state: 'not-requested', counts: null, text: 'Closure was not checked: this run had no -Plan file. Every item below is a proposal. After the change, run VSAT again with -Plan plan.json to check which items closed.' },
      items: items
    };
  }

  function model(data) {
    const A = obj(obj(data) && data.analysis) || {};
    return { scenarios: scenariosOf(obj(A.scenarios)), plan: planOf(obj(A.plan)) };
  }

  // Export text, built from the embedded plan (the redacted plan in a redacted report).
  function csvCell(v) {
    let s = v === null || v === undefined ? '' : (typeof v === 'boolean' ? (v ? 'True' : 'False') : String(v));
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }
  function planCsv(P) {
    P = obj(P) || {};
    const closed = Object.create(null);
    arr(obj(P.closure) && P.closure.items).forEach(function (c) { if (obj(c)) closed[str(c.itemId)] = c; });
    const rows = arr(P.items).map(function (it) {
      it = obj(it) || {};
      const imp = obj(it.impact) || {};
      const c = closed[str(it.itemId)];
      return [it.rank, it.itemId, it.ruleId, it.assetName, it.assetType, it.workPackage, it.owner, it.changeWindow, it.applicability, imp.before, imp.after, arr(imp.dependencyRisks).length, it.score, it.unknown, it.confidence, c ? c.state : '', c ? c.reason : ''];
    });
    return '\uFEFF' + [PLAN_COLUMNS].concat(rows).map(function (r) { return r.map(csvCell).join(','); }).join('\r\n') + '\r\n';
  }
  function planJson(P) { return JSON.stringify(P, null, 2) + '\n'; }

  // ------------------------------------------------------------------ render (DOM only)
  function h(tag, attrs) {
    const el = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      const v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (!SAFE.test(k)) throw new Error('Attribute not allowed: ' + k);
      el.setAttribute(k, v === true ? '' : String(v));
    });
    for (let i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
  }
  function tag(tone, text) { return h('span', { class: 'sp-tag sp-' + tone }, text); }
  function simTag() { return h('span', { class: 'sp-sim' }, 'simulated'); }
  function notice(kind, title, text) { return h('div', { class: 'notice notice-' + kind, role: kind === 'bad' ? 'alert' : null }, h('strong', null, title), text); }
  function list(items, empty) {
    return items.length ? h('ul', { class: 'sp-list' }, items.map(function (x) { return h('li', null, typeof x === 'string' ? x : [x.text, ' ', simTag()]); })) : h('p', { class: 'muted small' }, empty);
  }
  function kv(rows) {
    return h('dl', { class: 'kv sp-kv' }, rows.filter(function (r) { return r[1] !== '' && r[1] !== null && !(Array.isArray(r[1]) && !r[1].length); })
      .map(function (r) { return [h('dt', null, r[0]), h('dd', { class: r[2] ? 'mono sp-hash' : null }, Array.isArray(r[1]) ? r[1].join('; ') : r[1])]; }));
  }
  function table(label, cols, rows) {
    return h('div', { class: 'table-wrap sp-table', role: 'region', 'aria-label': label, tabindex: '0' },
      h('table', null,
        h('thead', null, h('tr', null, cols.map(function (c) { return h('th', { scope: 'col', class: c.num ? 'sp-num' : null }, c.title); }))),
        h('tbody', null, rows.map(function (r) { return h('tr', null, cols.map(function (c) { return h('td', { class: c.num ? 'sp-num' : null }, c.cell(r)); })); }))));
  }

  function renderScenario(s, open) {
    const c = s.counts;
    // The affected table is built on first open: 50 scenarios of up to 500 entries would stall the page.
    const d = h('details', { class: 'card sp-scenario', open: open },
      h('summary', null,
        h('span', { class: 'sp-sum-title' }, s.title),
        h('span', { class: 'sp-counts' }, tag('bad', c.known + ' known'), tag('warn', c.possible + ' possible'), tag('neutral', c.unknown + ' unknown'), s.truncated ? tag('warn', 'partial') : null)),
      h('p', { class: 'sp-id muted small' }, 'Scenario ', h('code', null, s.id), '. Every line and entry below is simulated.'),
      h('div', { class: 'sp-three' },
        h('section', { 'aria-label': 'Facts' }, h('h3', null, 'Facts'), h('p', { class: 'sp-help' }, 'What the scenario removed from the model.'), list(s.facts, 'None recorded.')),
        h('section', { 'aria-label': 'Modeled' }, h('h3', null, 'Modeled'), h('p', { class: 'sp-help' }, 'What the solver concluded, and its limits.'), list(s.modeled, 'None recorded.')),
        h('section', { 'aria-label': 'Assumptions' }, h('h3', null, 'Assumptions'), h('p', { class: 'sp-help' }, 'Stated in the scenario file, not checked by VSAT.'), list(s.assumptions, 'None stated in the scenario file.'))));
    let built = false;
    const build = function () { if (built || !d.open) return; built = true; d.appendChild(affectedTable(s)); };
    d.addEventListener('toggle', build);
    build();
    return d;
  }

  function affectedTable(s) {
    return s.affected.length
        ? table('Affected by ' + s.title, [
          { title: 'Asset', cell: function (a) { return [h('strong', null, a.name), h('span', { class: 'sp-sub' }, a.nodeKind || 'kind not recorded')]; } },
          { title: 'Impact', cell: function (a) { return [tag(a.tone, a.impactText), h('span', { class: 'sp-sub' }, a.category)]; } },
          { title: 'Why', cell: function (a) { return h('ul', { class: 'sp-list sp-tight' }, a.reasons.map(function (r) { return h('li', null, r); })); } },
          { title: 'Alternates, controls, recovery', cell: function (a) {
            const parts = [];
            if (a.alternates.length) parts.push('Alternates: ' + a.alternates.join(', '));
            if (a.controls.length) parts.push('Removed controls: ' + a.controls.join(', '));
            if (a.recovery.length) parts.push('Recovery: ' + a.recovery.join(', '));
            if (a.redundancy) parts.push('Redundancy: ' + a.redundancy);
            return parts.length ? h('ul', { class: 'sp-list sp-tight' }, parts.map(function (p) { return h('li', null, p); })) : h('span', { class: 'muted' }, 'none');
          } },
          { title: 'Service', cell: function (a) { return a.criticality || a.rto || a.rtoGap ? h('ul', { class: 'sp-list sp-tight' }, [a.criticality ? 'Criticality ' + a.criticality : '', a.rto ? 'RTO ' + a.rto : '', a.rpo ? 'RPO ' + a.rpo : '', a.rtoGap ? 'Gap: ' + a.rtoGap : ''].filter(Boolean).map(function (p) { return h('li', null, p); })) : h('span', { class: 'muted' }, 'not a service'); } }
        ], s.affected)
        : h('p', { class: 'muted' }, 'Nothing is affected in this scenario.');
  }

  function renderItem(it) {
    const tone = it.closure.state === 'closed' ? 'ok' : it.closure.state === 'not-requested' ? 'info' : it.closure.state === 'unsupported' ? 'neutral' : 'warn';
    return h('details', { class: 'card sp-item' },
      h('summary', null,
        h('span', { class: 'sp-rank', title: 'Rank' }, '#' + it.rank),
        h('span', { class: 'sp-sum-title' }, it.ruleId, h('span', { class: 'sp-sub' }, it.assetName + (it.assetType ? ' (' + it.assetType + ')' : ''))),
        h('span', { class: 'sp-counts' }, h('span', { class: 'sp-flip' }, it.before + ' to ' + it.afterText), tag(tone, it.status))),
      h('p', { class: 'sp-closure' }, h('strong', null, it.status + '. '), it.closure.text),
      it.closure.detail.length ? list(it.closure.detail, '') : null,
      h('div', { class: 'sp-cols' },
        h('section', null, h('h3', null, 'Proposed change'),
          kv([['Applicability', it.applicabilityText], ['Why', it.applicabilityReasons], ['Before', it.before + (it.observedBefore ? ': ' + it.observedBefore : '')], ['After (simulated)', it.afterText + (it.observedAfter ? ': ' + it.observedAfter : '')], ['Confidence', it.confidence]]),
          it.patch.length ? [h('h4', null, 'Data change on the overlay copy'), h('ul', { class: 'sp-list' }, it.patch.map(function (p) { return h('li', null, h('code', null, p.target), ': ' + p.before + ' to ' + p.value); }))] : null,
          it.preconditions.length ? [h('h4', null, 'Preconditions'), h('ul', { class: 'sp-list' }, it.preconditions.map(function (p) { return h('li', null, tag(p.state === 'pass' ? 'ok' : p.state === 'fail' ? 'bad' : 'neutral', p.state || 'unknown'), ' ', p.text); }))] : null,
          h('h4', null, 'Residual'), list(it.residual, 'Nothing else fails on this asset.'),
          h('h4', null, 'Not assessed'), list(it.unassessed, 'Nothing left unassessed.')),
        h('section', null, h('h3', null, 'Work package'),
          kv([['Owner', it.owner], ['Import record owner', it.recordOwner], ['Work package', it.workPackage], ['Change window', it.changeWindow ? 'maintenance window needed' : 'no window needed'], ['Operational impact', it.operationalImpact], ['Prerequisites', it.prerequisites], ['Manual steps', it.manualSteps], ['Rollback', it.rollback.text], ['Rollback (work package)', it.rollback.workPackage], ['Restore values', it.rollback.patch], ['Validator rules', it.validators], ['How to check', it.validation]]))),
      h('h3', null, 'Dependency risks (' + it.risks.length + ')'),
      it.risks.length ? h('ul', { class: 'sp-list sp-risks' }, it.risks.map(function (r) { return h('li', null, h('strong', null, r.title), ' ', h('span', { class: 'sp-sub-inline' }, r.detail), h('br', null), r.reason); })) : h('p', { class: 'muted small' }, 'None found in the simulation.'),
      h('h3', null, 'Score ' + it.score + (it.unknownInputs.length ? ' (inputs not known: ' + it.unknownInputs.join(', ') + ')' : '')),
      table('Score inputs for ' + it.itemId, [
        { title: 'Input', cell: function (x) { return x.label; } },
        { title: 'Value', num: true, cell: function (x) { return String(x.value); } },
        { title: 'Weight', num: true, cell: function (x) { return String(x.weight); } },
        { title: 'Points', num: true, cell: function (x) { return String(x.points); } }
      ], it.inputs),
      it.techniques.length ? h('p', { class: 'muted small' }, 'ATT&CK control evidence with every applicable item applied (simulated): ' + it.techniques.map(function (t) { return t.id + ' ' + t.before + ' to ' + t.after; }).join('; ') + '.') : null,
      h('p', { class: 'muted small' }, 'Item ', h('code', null, it.itemId), ', template ', h('code', null, it.templateId), '.'));
  }

  function download(name, type, text, status) {
    const url = URL.createObjectURL(new Blob([text], { type: type }));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.hidden = true;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 1500);
    status.textContent = 'Download started: ' + name;
  }

  function render(el, data) {
    const m = model(data);
    const D = obj(data) || {};
    el.appendChild(h('div', { class: 'page-head' }, h('div', null,
      h('h1', null, 'What-if and plan'),
      h('p', null, 'Simulated outages on the dependency model, and proposed changes ranked by the plan. Nothing here was applied to any system.'))));

    const S = m.scenarios;
    el.appendChild(h('h2', { class: 'sp-h2' }, 'Scenarios'));
    if (S.state !== 'ok') el.appendChild(notice(S.state === 'error' ? 'bad' : 'info', S.state === 'error' ? 'Scenario analysis failed' : S.state === 'empty' ? 'No scenarios' : 'No scenarios simulated', ' ' + S.message));
    else {
      if (S.statement) el.appendChild(h('p', { class: 'sp-statement' }, S.statement));
      el.appendChild(h('p', { class: 'sp-legend muted small' }, 'Known: the model shows the loss through observed or imported dependencies. Possible: it may happen; the path runs through a declared, cooling or unconfirmed link. Unknown: the model cannot tell. Missing data never reads as safe.'));
      S.list.forEach(function (s, i) { el.appendChild(renderScenario(s, i === 0)); });
      if (S.inputs.length) el.appendChild(h('details', { class: 'sp-inputs' }, h('summary', null, 'Scenario inputs'), kv(S.inputs.map(function (r) { return [r[0], r[1], true]; }))));
    }

    const P = m.plan;
    el.appendChild(h('h2', { class: 'sp-h2' }, 'Plan'));
    if (P.state === 'absent' || P.state === 'error') { el.appendChild(notice(P.state === 'error' ? 'bad' : 'info', P.state === 'error' ? 'Plan analysis failed' : 'No plan', ' ' + P.message)); return; }
    if (P.statement) el.appendChild(h('p', { class: 'sp-statement' }, P.statement));
    const allClosed = P.closure.state === 'checked' && P.closure.counts.open + P.closure.counts.unsupported === 0 && P.closure.counts.closed > 0;
    el.appendChild(notice(allClosed ? 'ok' : 'info', P.closure.state === 'checked'
      ? 'Closure checked: ' + P.closure.counts.closed + ' closed, ' + P.closure.counts.open + ' open, ' + P.closure.counts.unsupported + ' unsupported'
      : 'Closure not checked', ' ' + P.closure.text));
    P.notes.forEach(function (n) { el.appendChild(notice('warn', 'Partial simulation', ' ' + n)); });

    const status = h('p', { class: 'sp-dl-status muted small', role: 'status' });
    const plan = obj(D.analysis) && D.analysis.plan;
    const dl = function (label, name, type, make) { const b = h('button', { type: 'button', class: 'btn' }, label); b.addEventListener('click', function () { download(name, type, make(plan), status); }); return b; };
    el.appendChild(h('div', { class: 'card sp-head' },
      kv(P.meta.map(function (r) { return [r[0], r[1], r[0] === 'Plan ID']; })),
      h('div', { class: 'sp-actions' },
        dl('Download plan.json', 'plan.json', 'application/json', planJson),
        dl('Download plan.csv', 'plan.csv', 'text/csv', planCsv)),
      h('p', { class: 'muted small' }, 'Built from the plan inside this report' + (D.redacted ? ' (the redacted copy)' : '') + '. Give plan.json to a later run with -Plan to check closure.'),
      status));

    if (P.state === 'empty') { el.appendChild(notice('info', 'Nothing to propose', ' ' + P.message)); return; }

    el.appendChild(h('div', { class: 'card' }, h('h3', null, 'How items are ranked'),
      h('p', { class: 'muted small' }, 'Score = the sum of each input times its weight. Higher scores rank first; ties go by item ID. An input VSAT could not establish counts as 0 and is listed on the item.'),
      table('Plan weights', [
        { title: 'Input', cell: function (w) { return w.label; } },
        { title: 'Weight', num: true, cell: function (w) { return String(w.weight); } }
      ], P.weights)));

    el.appendChild(h('h3', { class: 'sp-h3' }, 'Proposed items (' + P.items.length + ')'));
    P.items.forEach(function (it) { el.appendChild(renderItem(it)); });
  }

  return { model: model, render: render, planCsv: planCsv, planJson: planJson, PLAN_COLUMNS: PLAN_COLUMNS };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = VsatScenarioPlanView;
if (typeof window !== 'undefined' && window.VsatViews) window.VsatViews.register('simulate', 'What-if and plan', VsatScenarioPlanView.render);
