/* VSAT ATT&CK view (v3 Task 10). Reads results.attack.coverage, written by src/79-Attack.ps1
 * (Get-VsatAttackCoverage), and shows the Enterprise and ICS matrices, the four summary measures,
 * the gap list and the telemetry requirements. model(data) is pure (no DOM), so
 * tests/js/attack-view.test.mjs runs it under node.
 * Security: all data is untrusted. DOM is built with createElement/textContent and an attribute
 * allow-list only; no HTML parsing, no dynamic code, no network, no storage. */
var VsatAttackView = (function () {
  'use strict';
  const SAFE = /^(?:class|id|role|tabindex|title|type|scope|colspan|hidden|aria-[a-z]+|data-[a-z-]+)$/;
  const PAGE = 100;
  const DOMAIN_LABEL = { 'enterprise-attack': 'Enterprise', 'ics-attack': 'ICS' };
  const MEASURES = [
    ['catalogCompleteness', 'Catalog size'],
    ['reviewedMappings', 'Reviewed mappings'],
    ['applicableAssessed', 'Applicable, with control evidence'],
    ['unknown', 'Applicability unknown', ' in the catalog']
  ];
  // One state word per technique cell; the tone (color) only repeats the word.
  const STATES = {
    fail: ['Controls fail', 'bad'],
    mixed: ['Controls mixed', 'warn'],
    pass: ['Controls pass', 'ok'],
    open: ['No control evidence', 'info'],
    na: ['Not applicable', 'na'],
    unknown: ['Applicability unknown', 'neutral']
  };
  const STATE_ORDER = ['fail', 'mixed', 'pass', 'open', 'na', 'unknown'];
  const HELP = {
    applicability: { applicable: 'an exposure mapping hit an attack-path edge, or a mitigating check ran on an in-scope asset', 'not-applicable': 'ruled out by the evidence', unknown: 'nothing in this run showed whether it applies' },
    assessability: { automated: 'an automated check or an attack-path edge assessed it', manual: 'only manual checks map to it', unassessed: 'nothing in this run assessed it' },
    controlEvidence: { pass: 'every mitigating check passed', fail: 'mitigating checks failed', mixed: 'mitigating checks disagree, or some passed and others could not be decided', unknown: 'no mitigating check returned PASS or FAIL' },
    telemetry: { present: 'a collected fact records a required data component', missing: 'MITRE detection strategies name data components; none was evidenced in this run', unknown: 'no MITRE detection strategy names a data component for it' }
  };
  const NOT_ASSESSED = 'not assessed: a configuration audit does not test detection';

  function str(v) { return v === null || v === undefined ? '' : String(v); }
  function arr(v) { return Array.isArray(v) ? v : []; }
  function obj(v) { return v && typeof v === 'object' && !Array.isArray(v) ? v : null; }
  function num(v) { const n = Number(v); return isFinite(n) ? n : 0; }
  function fmtN(v) { return num(v).toLocaleString('en-US'); }
  function ord(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
  function plural(n, one, many) { return fmtN(n) + ' ' + (n === 1 ? one : many); }

  // ------------------------------------------------------------------ model (pure)
  function stateOf(t) {
    if (t.applicability === 'applicable') return { pass: 'pass', fail: 'fail', mixed: 'mixed' }[t.controlEvidence] || 'open';
    return t.applicability === 'not-applicable' ? 'na' : 'unknown';
  }

  // The coverage object lists mapping record IDs only. Status comes from the rule's attack block
  // (RULE-<rule>-<technique>), then from attack-path edges (MAP-*), then from the domain summary:
  // 0 reviewed records means every record of that domain is proposed.
  function statusIndex(D) {
    const rules = new Map(), edges = new Map();
    arr(D.rules).forEach(function (r) { r = obj(r); if (r && obj(r.attack) && r.attack.status) rules.set(str(r.id), str(r.attack.status)); });
    arr(obj(obj(D.analysis) && D.analysis.blastRadius) && D.analysis.blastRadius.edges).forEach(function (e) {
      arr(obj(e) && e.attackMappings).forEach(function (m) { m = obj(m); if (m && m.id && m.status) edges.set(str(m.id), str(m.status)); });
    });
    return function (id, techId, reviewed) {
      const pre = 'RULE-', suf = '-' + techId;
      if (id.indexOf(pre) === 0 && id.slice(-suf.length) === suf && rules.has(id.slice(pre.length, -suf.length))) return rules.get(id.slice(pre.length, -suf.length));
      if (edges.has(id)) return edges.get(id);
      return reviewed && reviewed.denominator > 0 && reviewed.numerator === 0 ? 'proposed' : 'status not recorded';
    };
  }

  function domainModel(d, C, statusOf) {
    const cd = obj(obj(C.catalog) && obj(C.catalog.domains) && C.catalog.domains[d]) || {};
    const dcNames = obj(obj(C.catalog) && C.catalog.dataComponents) || {};
    const sum = obj(obj(C.summary) && C.summary[d]) || {};
    const label = DOMAIN_LABEL[d] || d;
    const pair = function (k) { const p = obj(sum[k]) || {}; return { numerator: num(p.numerator), denominator: num(p.denominator), label: str(p.label) }; };
    const reviewed = pair('reviewedMappings');
    const tacticName = new Map(arr(cd.tactics).map(function (x) { return [str(obj(x) && x.shortname), str(obj(x) && x.name) || str(obj(x) && x.shortname)]; }));

    const rows = arr(C.techniques).map(obj).filter(function (t) { return t && str(t.domain) === d && str(t.id); }).map(function (t) {
      const id = str(t.id);
      const st = stateOf(t);
      const gap = obj(t.gap);
      return {
        id: id, name: str(t.name) || id, parent: str(t.parent),
        tactics: arr(t.tactics).map(str), tacticNames: arr(t.tactics).map(function (x) { return tacticName.get(str(x)) || str(x); }),
        applicability: str(t.applicability) || 'unknown', applicabilityReason: str(t.applicabilityReason),
        assessability: str(t.assessability) || 'unassessed',
        controlEvidence: str(t.controlEvidence) || 'unknown',
        telemetry: str(t.telemetry) || 'unknown',
        detectionValidation: str(t.detectionValidation) === 'not-assessed' ? NOT_ASSESSED : str(t.detectionValidation),
        state: st, stateText: STATES[st][0], tone: STATES[st][1],
        mappings: arr(t.mappings).map(function (m) { return { id: str(m), status: statusOf(str(m), id, reviewed) }; }),
        gap: gap ? { owner: str(gap.owner), reason: str(gap.reason) } : null,
        dataComponents: arr(t.dataComponents).map(function (x) { return { id: str(x), name: str(dcNames[str(x)]) || str(x) }; }),
        subs: []
      };
    }).sort(function (a, b) { return ord(a.id, b.id); });
    const byId = new Map(rows.map(function (r) { return [r.id, r]; }));
    rows.forEach(function (r) { const p = r.parent && byId.get(r.parent); if (p) p.subs.push(r.id); });

    // Matrix: tactic columns in catalog order; top-level techniques by name (a sub-technique whose
    // parent is absent stands on its own). A technique with several tactics sits in each column.
    const top = rows.filter(function (r) { return !r.parent || !byId.has(r.parent); }).sort(function (a, b) { return ord(a.name.toLowerCase(), b.name.toLowerCase()) || ord(a.id, b.id); });
    const cell = function (r) {
      const subApplicable = r.subs.filter(function (s) { return byId.get(s).applicability === 'applicable'; }).length;
      return { id: r.id, name: r.name, state: r.state, stateText: r.stateText, tone: r.tone, subCount: r.subs.length, subApplicable: subApplicable };
    };
    const tactics = arr(cd.tactics).map(obj).filter(Boolean).map(function (x) {
      const sn = str(x.shortname);
      return { id: str(x.id), shortname: sn, name: str(x.name) || sn, cells: top.filter(function (r) { return r.tactics.indexOf(sn) >= 0; }).map(cell) };
    });
    const placed = new Set(tactics.map(function (x) { return x.shortname; }));
    const orphans = top.filter(function (r) { return !r.tactics.some(function (s) { return placed.has(s); }); });
    if (orphans.length) tactics.push({ id: '', shortname: '', name: 'No tactic in the catalog', cells: orphans.map(cell) });

    // Gaps grouped by reason: applicable techniques first, then other evidence gaps, mapped but
    // unmatched, and the no-route group last.
    const groups = new Map();
    rows.forEach(function (r) {
      if (!r.gap) return;
      const k = r.gap.reason || 'no reason recorded';
      if (!groups.has(k)) groups.set(k, { reason: k, rows: [], applicable: 0 });
      const g = groups.get(k); g.rows.push(r); if (r.applicability === 'applicable') g.applicable++;
    });
    const rank = function (g) { return g.applicable ? 0 : g.reason === 'no VSAT assessment route' ? 3 : g.reason.indexOf('mapped, but') === 0 ? 2 : 1; };
    const gaps = Array.from(groups.values()).map(function (g) {
      const owners = Array.from(new Set(g.rows.map(function (r) { return r.gap.owner; }))).sort(ord);
      return { reason: g.reason, count: g.rows.length, applicable: g.applicable, owners: owners, rank: rank(g), open: rank(g) < 3, rows: g.rows };
    }).sort(function (a, b) { return a.rank - b.rank || b.count - a.count || ord(a.reason, b.reason); });

    // Telemetry requirements: data components named by the techniques' detection strategies.
    const tel = new Map();
    rows.forEach(function (r) {
      r.dataComponents.forEach(function (c) {
        if (!tel.has(c.id)) tel.set(c.id, { id: c.id, name: c.name, techniques: 0, applicable: 0, present: 0 });
        const x = tel.get(c.id); x.techniques++; if (r.applicability === 'applicable') x.applicable++; if (r.telemetry === 'present') x.present++;
      });
    });
    const telemetry = Array.from(tel.values()).map(function (x) {
      x.state = x.present ? 'present for ' + plural(x.present, 'technique', 'techniques') : 'not evidenced in this run';
      return x;
    }).sort(function (a, b) { return b.applicable - a.applicable || b.techniques - a.techniques || ord(a.name, b.name); });

    const counts = {};
    STATE_ORDER.forEach(function (s) { counts[s] = 0; });
    rows.forEach(function (r) { counts[r.state]++; });

    return {
      id: d, label: label, version: str(cd.version),
      title: label + ' ATT&CK' + (cd.version ? ' ' + str(cd.version) : ''),
      summary: MEASURES.map(function (m) { const p = pair(m[0]); return { key: m[0], title: m[1], numerator: p.numerator, denominator: p.denominator, label: p.label, text: fmtN(p.numerator) + ' of ' + fmtN(p.denominator) + (m[2] || '') }; }),
      review: fmtN(reviewed.numerator) + ' of ' + plural(reviewed.denominator, label + ' mapping record', label + ' mapping records') + ' reviewed; ' + fmtN(reviewed.denominator - reviewed.numerator) + ' proposed by VSAT, not yet reviewed.',
      catalogNote: 'Catalog size: ' + fmtN(rows.length) + ' active ' + label + ' techniques and sub-techniques listed (' + fmtN(num(cd.activeTechniques)) + ' in the catalog' + (num(cd.historicalTechniques) ? ', ' + fmtN(num(cd.historicalTechniques)) + ' revoked or deprecated left out' : '') + '). Catalog size is not coverage.',
      legend: STATE_ORDER.map(function (s) { return { state: s, text: STATES[s][0], tone: STATES[s][1], count: counts[s] }; }),
      tactics: tactics, techniques: rows, gaps: gaps, telemetry: telemetry
    };
  }

  function model(data) {
    const D = obj(data) || {};
    const err = obj(obj(D.analysis) && D.analysis['attack-coverage']);
    if (err && str(err.status) === 'error') return { state: 'error', message: 'The ATT&CK coverage analysis failed: ' + (str(err.error) || 'no reason recorded') + '. Findings and the other pages are not affected; the collection log has the full message.' };
    const C = obj(obj(D.attack) && D.attack.coverage);
    if (!C || !obj(C.catalog) || !obj(C.catalog.domains)) return { state: 'absent', message: 'This results file has no ATT&CK coverage. It was written before VSAT 3, or the coverage analysis did not run. Re-run the assessment with VSAT 3 to add it.' };
    const statusOf = statusIndex(D);
    const keys = Object.keys(C.catalog.domains);
    const order = ['enterprise-attack', 'ics-attack'].filter(function (k) { return keys.indexOf(k) >= 0; }).concat(keys.filter(function (k) { return !DOMAIN_LABEL[k]; }).sort(ord));
    return {
      state: 'ok',
      statement: str(C.statement) || 'Configuration audit, no detection validation. Every mapping is proposed by VSAT until reviewed.',
      domains: order.map(function (d) { return domainModel(d, C, statusOf); })
    };
  }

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
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function chip(tone, text) { return h('span', { class: 'ak-chip ak-' + tone }, text); }

  function pagedTable(caption, columns, rows, empty) {
    const wrap = h('div');
    let page = 0;
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    const tw = h('div', { class: 'table-wrap ak-table', role: 'region', 'aria-label': caption, tabindex: '0' });
    const pager = h('div', { class: 'pager' });
    wrap.appendChild(tw); wrap.appendChild(pager);
    function draw() {
      clear(tw); clear(pager);
      const body = h('tbody');
      const slice = rows.slice(page * PAGE, page * PAGE + PAGE);
      if (!slice.length) body.appendChild(h('tr', null, h('td', { colspan: columns.length, class: 'empty' }, empty || 'None.')));
      slice.forEach(function (r) { body.appendChild(h('tr', null, columns.map(function (c) { return h('td', c.cls ? { class: c.cls } : null, c.get(r)); }))); });
      tw.appendChild(h('table', null, h('caption', { class: 'sr-only' }, caption), h('thead', null, h('tr', null, columns.map(function (c) { return h('th', { scope: 'col' }, c.label); }))), body));
      pager.appendChild(h('span', null, rows.length ? 'Rows ' + fmtN(page * PAGE + 1) + ' to ' + fmtN(Math.min(rows.length, page * PAGE + PAGE)) + ' of ' + fmtN(rows.length) : '0 rows'));
      if (pages > 1) {
        const prevB = h('button', { type: 'button', class: 'btn btn-sm' }, 'Previous');
        const nextB = h('button', { type: 'button', class: 'btn btn-sm' }, 'Next');
        prevB.disabled = page === 0; nextB.disabled = page >= pages - 1;
        prevB.addEventListener('click', function () { page--; draw(); });
        nextB.addEventListener('click', function () { page++; draw(); });
        pager.appendChild(h('span', { class: 'btn-group' }, prevB, h('span', { class: 'btn btn-sm', 'aria-live': 'polite' }, 'Page ' + (page + 1) + ' of ' + pages), nextB));
      }
    }
    draw();
    return wrap;
  }
  // A collapsed section whose body is built on first open (the full tables hold up to 706 rows).
  function lazy(title, open, build) {
    const d = h('details', { class: 'ak-more' }, h('summary', null, title));
    let done = false;
    const fill = function () { if (!done && d.open) { done = true; d.appendChild(build()); } };
    d.addEventListener('toggle', fill);
    if (open) { d.open = true; fill(); }
    return d;
  }
  function mappingList(ms) {
    return ms.length ? ms.map(function (m, i) { return [i ? ', ' : '', h('span', { class: 'mono' }, m.id), ' (' + m.status + ')']; }) : 'none';
  }
  const TECH_COLS = [
    { label: 'ID', cls: 'mono nowrap', get: function (r) { return r.id; } },
    { label: 'Technique', get: function (r) { return r.name; } },
    { label: 'Tactics', get: function (r) { return r.tacticNames.join(', '); } },
    { label: 'State', get: function (r) { return chip(r.tone, r.stateText); } },
    { label: 'Applicability', get: function (r) { return r.applicability; } },
    { label: 'Assessability', get: function (r) { return r.assessability; } },
    { label: 'Control evidence', get: function (r) { return r.controlEvidence; } },
    { label: 'Telemetry', get: function (r) { return r.telemetry; } },
    { label: 'Detection validation', get: function (r) { return r.detectionValidation.split(':')[0]; } },
    { label: 'Mappings (status)', cls: 'small', get: function (r) { return mappingList(r.mappings); } },
    { label: 'Gap owner and reason', cls: 'small', get: function (r) { return r.gap ? r.gap.owner + ': ' + r.gap.reason : ''; } }
  ];

  function detailBody(D, r) {
    const byId = new Map(D.techniques.map(function (t) { return [t.id, t]; }));
    const row = function (k, v) { return [h('dt', null, k), h('dd', null, v)]; };
    const parent = r.parent && byId.get(r.parent);
    return [
      h('div', { class: 'ak-detail-head' },
        h('h3', null, h('span', { class: 'mono' }, r.id), ' ', r.name),
        chip(r.tone, r.stateText),
        h('button', { type: 'button', class: 'btn btn-sm', 'data-close': '1' }, 'Close')),
      parent ? h('p', { class: 'small' }, 'Sub-technique of ', h('button', { type: 'button', class: 'ak-link', 'data-show': parent.id }, parent.id + ' ' + parent.name)) : null,
      h('dl', { class: 'kv ak-kv' },
        row('Tactics', r.tacticNames.join(', ') || 'none'),
        row('Applicability', r.applicability + ': ' + (r.applicabilityReason || HELP.applicability[r.applicability] || '')),
        row('Assessability', r.assessability + ': ' + (HELP.assessability[r.assessability] || '')),
        row('Control evidence', r.controlEvidence + ': ' + (HELP.controlEvidence[r.controlEvidence] || '')),
        row('Telemetry', r.telemetry + ': ' + (HELP.telemetry[r.telemetry] || '') + (r.dataComponents.length ? '. Required: ' + r.dataComponents.map(function (c) { return c.name + ' (' + c.id + ')'; }).join(', ') : '')),
        row('Detection validation', r.detectionValidation),
        row('Mappings', mappingList(r.mappings)),
        row('Gap', r.gap ? 'Owner: ' + r.gap.owner + '. Reason: ' + r.gap.reason : 'none')),
      r.subs.length ? [h('h4', null, 'Sub-techniques (' + r.subs.length + ')'), h('ul', { class: 'ak-subs' }, r.subs.map(function (id) {
        const s = byId.get(id);
        return h('li', null, h('button', { type: 'button', class: 'ak-link', 'data-show': s.id }, h('span', { class: 'mono' }, s.id), ' ', s.name), ' ', chip(s.tone, s.stateText));
      }))] : null
    ];
  }

  function matrix(D) {
    const panel = h('div', { class: 'card ak-detail', 'aria-live': 'polite' }, h('p', { class: 'muted' }, 'Select a technique to see its four states, mappings and gap.'));
    const cols = [];
    let current = null, selected = null;
    const grid = h('div', { class: 'ak-grid' });
    D.tactics.forEach(function (t, ci) {
      const ul = h('ul', { class: 'ak-cells', 'aria-label': t.name });
      const col = [];
      t.cells.forEach(function (c, ri) {
        const b = h('button', { type: 'button', class: 'ak-cell ak-' + c.tone, tabindex: '-1', 'data-id': c.id, 'data-c': ci, 'data-r': ri, title: c.id + ' ' + c.name },
          h('span', { class: 'ak-id mono' }, c.id),
          h('span', { class: 'ak-name' }, c.name),
          h('span', { class: 'ak-word' }, c.stateText),
          c.subCount ? h('span', { class: 'ak-sub' }, plural(c.subCount, 'sub-technique', 'sub-techniques') + (c.subApplicable ? ', ' + fmtN(c.subApplicable) + ' applicable' : '')) : null);
        col.push(b);
        ul.appendChild(h('li', null, b));
      });
      cols.push(col);
      grid.appendChild(h('div', { class: 'ak-col', role: 'group', 'aria-label': t.name + ', ' + plural(t.cells.length, 'technique', 'techniques') },
        h('div', { class: 'ak-tactic' }, h('span', null, t.name), h('span', { class: 'ak-count' }, fmtN(t.cells.length))), ul));
    });
    const first = cols.reduce(function (f, c) { return f || c[0]; }, null);
    if (first) { first.setAttribute('tabindex', '0'); current = first; }
    function focusCell(b) {
      if (!b) return;
      if (current) current.setAttribute('tabindex', '-1');
      b.setAttribute('tabindex', '0'); current = b; b.focus();
    }
    function show(id) {
      const r = D.techniques.find(function (t) { return t.id === id; });
      if (!r) return;
      if (selected) selected.forEach(function (b) { b.removeAttribute('aria-current'); });
      selected = cols.flat().filter(function (b) { return b.getAttribute('data-id') === id; });
      selected.forEach(function (b) { b.setAttribute('aria-current', 'true'); });
      clear(panel); add(panel, detailBody(D, r));
    }
    function close() {
      if (selected) selected.forEach(function (b) { b.removeAttribute('aria-current'); });
      selected = null;
      clear(panel); panel.appendChild(h('p', { class: 'muted' }, 'Select a technique to see its four states, mappings and gap.'));
      if (current) current.focus();
    }
    grid.addEventListener('click', function (ev) {
      const b = ev.target.closest('.ak-cell');
      if (!b) return;
      focusCell(b); show(b.getAttribute('data-id'));
    });
    grid.addEventListener('keydown', function (ev) {
      const b = ev.target.closest('.ak-cell');
      if (!b) return;
      const c = +b.getAttribute('data-c'), r = +b.getAttribute('data-r');
      let next = null;
      if (ev.key === 'ArrowDown') next = cols[c][r + 1];
      else if (ev.key === 'ArrowUp') next = cols[c][r - 1];
      else if (ev.key === 'Home') next = cols[c][0];
      else if (ev.key === 'End') next = cols[c][cols[c].length - 1];
      else if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') {
        const step = ev.key === 'ArrowRight' ? 1 : -1;
        for (let k = c + step; k >= 0 && k < cols.length && !next; k += step) if (cols[k].length) next = cols[k][Math.min(r, cols[k].length - 1)];
      }
      else if (ev.key === 'Escape' && selected) { ev.preventDefault(); close(); return; }
      else return;
      ev.preventDefault();
      focusCell(next);
    });
    panel.addEventListener('click', function (ev) {
      const t = ev.target.closest('button');
      if (!t) return;
      if (t.getAttribute('data-close')) close();
      else if (t.getAttribute('data-show')) show(t.getAttribute('data-show'));
    });
    panel.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { ev.preventDefault(); close(); } });
    return [
      h('div', { class: 'ak-scroll', role: 'region', 'aria-label': D.label + ' matrix. Arrow keys move between techniques, Enter opens details, Escape closes them.' }, grid),
      panel
    ];
  }

  function domainSection(D) {
    return h('section', { class: 'card ak-domain', 'aria-labelledby': 'ak-h-' + D.id },
      h('h2', { id: 'ak-h-' + D.id }, D.title),
      h('div', { class: 'ak-summary' }, D.summary.map(function (s) {
        return h('div', { class: 'ak-measure' }, h('p', { class: 'ak-m-title' }, s.title), h('p', { class: 'ak-m-value' }, s.text), h('p', { class: 'ak-m-label' }, s.label));
      })),
      h('p', { class: 'ak-review' }, chip('info', 'proposed'), ' ', D.review),
      h('p', { class: 'muted small' }, D.catalogNote),
      h('ul', { class: 'ak-legend', 'aria-label': 'States in this matrix' }, D.legend.map(function (l) { return h('li', null, chip(l.tone, l.text), ' ', fmtN(l.count)); })),
      matrix(D),
      h('h3', null, 'Gaps (' + fmtN(D.gaps.reduce(function (n, g) { return n + g.count; }, 0)) + ')'),
      D.gaps.length ? D.gaps.map(function (g) {
        return lazy(g.reason + ' (' + fmtN(g.count) + (g.applicable ? ', ' + fmtN(g.applicable) + ' applicable' : '') + '). Owner: ' + g.owners.join(', '), g.open && g.count <= PAGE, function () {
          return pagedTable('Gaps: ' + g.reason, [
            { label: 'ID', cls: 'mono nowrap', get: function (r) { return r.id; } },
            { label: 'Technique', get: function (r) { return r.name; } },
            { label: 'State', get: function (r) { return chip(r.tone, r.stateText); } },
            { label: 'Owner', get: function (r) { return r.gap.owner; } },
            { label: 'Mappings (status)', cls: 'small', get: function (r) { return mappingList(r.mappings); } }
          ], g.rows);
        });
      }) : h('p', { class: 'muted' }, 'No gaps recorded.'),
      h('h3', null, 'Telemetry requirements (' + fmtN(D.telemetry.length) + ' data components)'),
      h('p', { class: 'small muted' }, 'Read from MITRE detection strategies. Logs being present is not detection; VSAT records no data component, so a requirement reads "not evidenced in this run", never met.'),
      lazy('Data components by technique count', false, function () {
        return pagedTable(D.label + ' telemetry requirements', [
          { label: 'Data component', get: function (x) { return x.name; } },
          { label: 'ID', cls: 'mono nowrap', get: function (x) { return x.id; } },
          { label: 'Applicable techniques', cls: 'num', get: function (x) { return fmtN(x.applicable); } },
          { label: 'All techniques', cls: 'num', get: function (x) { return fmtN(x.techniques); } },
          { label: 'In this run', get: function (x) { return x.state; } }
        ], D.telemetry);
      }),
      h('h3', null, 'All techniques as a table'),
      lazy('Every ' + D.label + ' technique with its four states (' + fmtN(D.techniques.length) + ')', false, function () {
        return pagedTable(D.label + ' techniques', TECH_COLS, D.techniques);
      }));
  }

  function render(el, data) {
    const m = model(data);
    el.appendChild(h('div', { class: 'page-head' }, h('div', null,
      h('h1', null, 'ATT&CK'),
      h('p', null, 'MITRE ATT&CK Enterprise and ICS techniques, with what this run shows about each.'))));
    if (m.state !== 'ok') {
      el.appendChild(h('div', { class: 'notice ' + (m.state === 'error' ? 'notice-bad' : 'notice-info'), role: 'status' }, h('strong', null, m.state === 'error' ? 'ATT&CK coverage failed' : 'No ATT&CK coverage'), m.message));
      return;
    }
    el.appendChild(h('p', { class: 'ak-statement' }, m.statement));
    m.domains.forEach(function (D) { el.appendChild(domainSection(D)); });
  }

  return { model: model, render: render };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = VsatAttackView;
if (typeof window !== 'undefined' && window.VsatViews) window.VsatViews.register('attack', 'ATT&CK', VsatAttackView.render);
