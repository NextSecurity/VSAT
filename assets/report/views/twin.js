/* VSAT dependency twin view (v3 Task 8). Reads results.analysis.twin, the report projection written
 * by src/72-Twin.ps1 (Get-VsatTwinProjection), and draws it as a layered graph plus tables.
 * model(data, filters) is pure (no DOM) so tests/js/twin-view.test.mjs runs it under node.
 * Security: all data is untrusted. DOM is built with createElement/textContent and an attribute
 * allow-list only; no HTML parsing, no dynamic code, no network, no storage. */
var VsatTwinView = (function () {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const SAFE = /^(?:class|id|role|tabindex|title|type|value|for|scope|colspan|hidden|disabled|aria-[a-z]+|data-[a-z-]+)$/;
  const SAFE_SVG = /^(?:x|y|x1|y1|x2|y2|width|height|d|viewBox|class|role|tabindex|focusable|aria-[a-z]+|data-[a-z-]+)$/;
  const NONE = '__not-set__';
  const GRAPH_MAX = 300;
  const PAGE = 100;
  const STATUSES = ['observed', 'imported', 'declared', 'unknown'];
  const STATUS_HELP = { observed: 'collected by VSAT', imported: 'from an import file', declared: 'declared, not checked', unknown: 'not established' };
  const KIND_ORDER = ['depends-on', 'runs-on', 'feeds-power', 'cools', 'managed-by', 'authorized-for', 'backed-up-by', 'routes', 'enforces', 'observed-flow'];
  // feeds-power and cools point provider -> consumer; every other kind points consumer -> provider (72-Twin).
  const REVERSED = { 'feeds-power': true, 'cools': true };
  const CRIT_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
  const GAP_TEXT = { 'missing-dependency': 'Missing dependency', 'authorization-not-from-identity': 'Authorization not from identity data', 'reconcile-not-applied': 'Reconcile not applied', 'unknown-member': 'Unknown group member' };

  function str(v) { return v === null || v === undefined ? '' : String(v); }
  function arr(v) { return Array.isArray(v) ? v : []; }
  function obj(v) { return v && typeof v === 'object' && !Array.isArray(v) ? v : {}; }
  function num(v) { const n = Number(v); return isFinite(n) ? n : 0; }
  function fmtN(v) { return num(v).toLocaleString('en-US'); }
  function ord(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
  // ISO UTC -> 'YYYY-MM-DD HH:MM UTC' (seconds dropped); anything else is shown as written.
  function when(v) { return str(v).replace('T', ' ').replace(/:\d\d(\.\d+)?Z$/, ' UTC'); }
  function ends(e) { return REVERSED[e.kind] ? { consumer: e.target, provider: e.source } : { consumer: e.source, provider: e.target }; }

  // ------------------------------------------------------------------ model (pure)
  function model(data, filters) {
    const T = obj(data).analysis ? obj(obj(data).analysis).twin : null;
    if (!T || typeof T !== 'object') return { state: 'absent', message: 'This results file has no dependency twin. It was written before VSAT 3, or the twin analysis did not run. Re-run the assessment with VSAT 3 to add it.' };
    if (T.status === 'error') return { state: 'error', message: 'The dependency twin could not be built: ' + (str(T.error) || 'no reason recorded') + '. The collection log has the full message; findings and the other pages are not affected.' };
    const rawNodes = arr(T.nodes).filter(function (n) { return n && typeof n === 'object' && str(n.id); });
    if (!rawNodes.length) return { state: 'empty', message: 'The twin has no nodes: the evidence holds no assets and no imported records.' };
    const f = obj(filters);
    const F = { site: str(f.site), zone: str(f.zone), service: str(f.service), kind: str(f.kind), status: str(f.status) };
    const byId = new Map(rawNodes.map(function (n) { return [str(n.id), n]; }));
    const rawEdges = arr(T.edges).filter(function (e) { return e && typeof e === 'object' && str(e.source) && str(e.target); }).map(function (e) {
      return { e: e, kind: str(e.kind), status: STATUSES.indexOf(e.status) >= 0 ? e.status : 'unknown', source: str(e.source), target: str(e.target) };
    });

    // Filter choices come from the data. Missing site or zone is a choice of its own.
    function distinct(field) {
      const set = new Set(); let none = false;
      rawNodes.forEach(function (n) { if (str(n[field])) set.add(str(n[field])); else none = true; });
      const out = Array.from(set).sort(ord).map(function (v) { return { value: v, label: v }; });
      if (none) out.push({ value: NONE, label: 'Not set' });
      return out;
    }
    const kindSet = new Set(rawEdges.map(function (x) { return x.kind; }));
    const options = {
      sites: distinct('site'),
      zones: distinct('zone'),
      services: arr(T.services).filter(function (s) { return s && str(s.id); }).map(function (s) { return { value: str(s.id), label: (str(s.name) || str(s.id)) + (s.criticality ? ' (' + str(s.criticality) + ')' : '') }; }),
      kinds: KIND_ORDER.filter(function (k) { return kindSet.has(k); }).concat(Array.from(kindSet).filter(function (k) { return KIND_ORDER.indexOf(k) < 0; }).sort(ord)).map(function (k) { return { value: k, label: k }; }),
      statuses: STATUSES.map(function (s) { return { value: s, label: s + ' (' + STATUS_HELP[s] + ')' }; })
    };

    // Service filter: the service and everything it depends on, through any edge kind.
    let closure = null;
    if (F.service) {
      const prov = new Map();
      rawEdges.forEach(function (x) { const d = ends(x); if (!prov.has(d.consumer)) prov.set(d.consumer, []); prov.get(d.consumer).push(d.provider); });
      closure = new Set();
      const queue = [F.service];
      while (queue.length) {
        const id = queue.shift();
        if (closure.has(id) || !byId.has(id)) continue;
        closure.add(id);
        (prov.get(id) || []).forEach(function (p) { if (!closure.has(p)) queue.push(p); });
      }
    }
    function match(v, want) { return !want || (want === NONE ? !str(v) : str(v) === want); }
    function placeOk(id) { const n = byId.get(id); return !!n && match(n.site, F.site) && match(n.zone, F.zone); }
    function inScope(id) { return !closure || closure.has(id); }

    // An edge stays when its kind and status match, both ends are in the service scope and at least
    // one end matches the chosen place filters (the other end is shown as context). Nodes: the ends of
    // those edges, plus, unless a kind is chosen, every node that matches the place, scope and status.
    const keptEdges = rawEdges.filter(function (x) {
      return (!F.kind || x.kind === F.kind) && (!F.status || x.status === F.status) && inScope(x.source) && inScope(x.target) && (placeOk(x.source) || placeOk(x.target));
    });
    const keep = new Set();
    keptEdges.forEach(function (x) { if (byId.has(x.source)) keep.add(x.source); if (byId.has(x.target)) keep.add(x.target); });
    if (!F.kind) rawNodes.forEach(function (n) { const id = str(n.id); if (placeOk(id) && inScope(id) && (!F.status || n.status === F.status)) keep.add(id); });

    function nameOf(id) { const n = byId.get(id); return n ? (str(n.name) || id) : id; }
    const nodes = rawNodes.filter(function (n) { return keep.has(str(n.id)); }).map(function (n) {
      const id = str(n.id);
      const missing = id.indexOf('unknown:') === 0 || n.kind === 'unknown';
      const notes = [];
      if (missing) {
        const via = str(n.via).split('|');
        notes.push('missing dependency' + (via.length === 3 ? ': named by ' + via[1] + ' (' + via[0] + '), not found in the evidence' : ', not found in the evidence'));
      }
      const c = obj(n.conflict);
      if (arr(c.with).length) notes.push('conflict on ' + (str(c.field) || 'identity') + ' with ' + arr(c.with).map(str).join(', '));
      if (arr(n.merged).length) notes.push('merged with ' + arr(n.merged).map(str).join(', ') + (n.mergeBasis ? ' (' + str(n.mergeBasis) + ')' : ''));
      return {
        id: id, name: str(n.name) || id, kind: str(n.kind), site: n.site === undefined ? null : n.site, zone: n.zone === undefined ? null : n.zone,
        criticality: str(n.criticality), status: STATUSES.indexOf(n.status) >= 0 ? n.status : 'unknown', owner: str(n.owner),
        sourceRecordId: str(n.sourceRecordId), collectedUtc: str(n.collectedUtc), missing: missing, note: notes.join('; '), layer: 0, row: 0
      };
    });
    const edges = keptEdges.filter(function (x) { return keep.has(x.source) && keep.has(x.target); }).map(function (x) {
      const e = x.e;
      return {
        id: str(e.id), source: x.source, target: x.target, sourceName: nameOf(x.source), targetName: nameOf(x.target), kind: x.kind,
        status: x.status, dashed: x.status === 'unknown', label: x.status, confidence: str(e.confidence), sourceRecordId: str(e.sourceRecordId),
        collectedUtc: str(e.collectedUtc), collected: when(e.collectedUtc), owner: str(e.owner)
      };
    });

    // Layered layout: a node sits one column right of every consumer that depends on it (longest
    // path, bounded so cycles end). Within a column: linked nodes first, then criticality, kind, name.
    const layer = new Map(nodes.map(function (n) { return [n.id, 0]; }));
    const links = edges.map(ends);
    const MAXL = 24;
    for (let pass = 0; pass < MAXL; pass++) {
      let moved = false;
      links.forEach(function (d) {
        const want = Math.min(MAXL, layer.get(d.consumer) + 1);
        if (d.consumer !== d.provider && layer.get(d.provider) < want) { layer.set(d.provider, want); moved = true; }
      });
      if (!moved) break;
    }
    const linked = new Set(); links.forEach(function (d) { linked.add(d.consumer); linked.add(d.provider); });
    const used = Array.from(new Set(layer.values())).sort(function (a, b) { return a - b; });
    nodes.forEach(function (n) { n.layer = used.indexOf(layer.get(n.id)); });
    nodes.sort(function (a, b) {
      return a.layer - b.layer || (linked.has(b.id) ? 1 : 0) - (linked.has(a.id) ? 1 : 0) ||
        (CRIT_RANK[a.criticality] === undefined ? 4 : CRIT_RANK[a.criticality]) - (CRIT_RANK[b.criticality] === undefined ? 4 : CRIT_RANK[b.criticality]) ||
        ord(a.kind, b.kind) || ord(a.name, b.name) || ord(a.id, b.id);
    });
    // One barycenter sweep cuts line crossings: each column follows the mean row of its consumers.
    const consumersOf = new Map();
    links.forEach(function (d) { if (!consumersOf.has(d.provider)) consumersOf.set(d.provider, []); consumersOf.get(d.provider).push(d.consumer); });
    const byLayer = [];
    nodes.forEach(function (n, i) { n.i = i; (byLayer[n.layer] = byLayer[n.layer] || []).push(n); });
    const rowOf = new Map();
    byLayer.forEach(function (col, L) {
      const key = new Map(col.map(function (n) {
        const rs = (consumersOf.get(n.id) || []).filter(function (c) { return rowOf.has(c); }).map(function (c) { return rowOf.get(c); });
        return [n.id, L && rs.length ? rs.reduce(function (a, b) { return a + b; }, 0) / rs.length : L ? Infinity : n.i];
      }));
      col.sort(function (a, b) { const ka = key.get(a.id), kb = key.get(b.id); return ka === kb ? a.i - b.i : ka < kb ? -1 : 1; });
      col.forEach(function (n, r) { n.row = r; rowOf.set(n.id, r); delete n.i; });
    });
    nodes.sort(function (a, b) { return a.layer - b.layer || a.row - b.row; });

    // Truncation, stated from the projection's own counts.
    const tot = obj(T.totals), sh = obj(T.shown);
    const notices = [];
    const gapsShown = arr(T.gaps).length, conflictsShown = arr(T.conflicts).length;
    if (num(sh.nodes) < num(tot.nodes) || num(sh.edges) < num(tot.edges)) notices.push('This page shows ' + fmtN(sh.nodes) + ' of ' + fmtN(tot.nodes) + ' nodes and ' + fmtN(sh.edges) + ' of ' + fmtN(tot.edges) + ' edges, picked by service criticality. twin.json in the output folder holds all of them.');
    if (num(tot.gaps) > gapsShown) notices.push(fmtN(gapsShown) + ' of ' + fmtN(tot.gaps) + ' gaps are listed here; twin.json holds the rest.');
    if (num(tot.conflicts) > conflictsShown) notices.push(fmtN(conflictsShown) + ' of ' + fmtN(tot.conflicts) + ' conflicts are listed here; twin.json holds the rest.');
    if (tot.twinTruncated) notices.push('The twin itself stopped at its node or edge limit, so twin.json is incomplete too.');
    if (T.truncated && !notices.length) notices.push('This page shows part of the twin. twin.json in the output folder holds all of it.');

    return {
      state: 'ok', label: str(T.label), truncated: !!T.truncated || notices.length > 0, notices: notices, options: options, filters: F,
      nodes: nodes, edges: edges, total: { nodes: rawNodes.length, edges: rawEdges.length },
      gaps: arr(T.gaps).filter(function (g) { return g && typeof g === 'object'; }),
      conflicts: arr(T.conflicts).filter(function (c) { return c && typeof c === 'object'; }),
      redundancyGroups: arr(T.redundancyGroups).filter(function (g) { return g && typeof g === 'object'; }),
      draw: nodes.length > 0 && nodes.length <= GRAPH_MAX, graphMax: GRAPH_MAX
    };
  }

  // ------------------------------------------------------------------ DOM helpers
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
  function s(tag, attrs, parent, text) {
    const el = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (!SAFE_SVG.test(k)) throw new Error('SVG attribute not allowed: ' + k);
      if (attrs[k] !== null && attrs[k] !== undefined) el.setAttribute(k, String(attrs[k]));
    });
    if (text !== undefined) el.textContent = String(text);
    if (parent) parent.appendChild(el);
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function fit(t, max) { return t.length > max ? t.slice(0, max - 1) + '…' : t; }
  function prov(status) { return h('span', { class: 'tw-prov tw-p-' + status }, status); }

  function pagedTable(caption, columns, rows, empty) {
    const wrap = h('div');
    let page = 0;
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    const tw = h('div', { class: 'table-wrap' });
    const pager = h('div', { class: 'pager' });
    wrap.appendChild(tw); wrap.appendChild(pager);
    function draw() {
      clear(tw); clear(pager);
      const body = h('tbody');
      const slice = rows.slice(page * PAGE, page * PAGE + PAGE);
      if (!slice.length) body.appendChild(h('tr', null, h('td', { colspan: columns.length, class: 'empty' }, empty)));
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

  // ------------------------------------------------------------------ render
  const COLW = 290, BOXW = 210, BOXH = 36, ROWH = 46, PAD = 14;

  function render(el, data) {
    el.appendChild(h('div', { class: 'page-head' }, h('div', null,
      h('h1', { id: 'h-twin' }, 'Dependencies'),
      h('p', null, 'What each service, VM and host depends on: hosts, storage, power, cooling, management, identity and backup. Built from collected evidence and your import files; read-only.'))));
    const first = model(data);
    if (first.state !== 'ok') {
      el.appendChild(h('div', { class: 'notice ' + (first.state === 'error' ? 'notice-bad' : 'notice-info'), role: first.state === 'error' ? 'alert' : null },
        h('strong', null, first.state === 'error' ? 'Twin analysis failed' : first.state === 'empty' ? 'Nothing to show' : 'No dependency twin'), first.message));
      return;
    }
    if (first.label) el.appendChild(h('p', { class: 'tw-label' }, first.label));
    if (first.notices.length) el.appendChild(h('div', { class: 'notice notice-warn', role: 'status' }, h('strong', null, 'Partial view'), h('ul', { class: 'plain' }, first.notices.map(function (t) { return h('li', null, t); }))));

    const filters = { site: '', zone: '', service: '', kind: '', status: '' };
    const defs = [['site', 'Site', 'All sites', 'sites'], ['zone', 'Zone', 'All zones', 'zones'], ['service', 'Service', 'All services', 'services'], ['kind', 'Dependency', 'All kinds', 'kinds'], ['status', 'Provenance', 'Any provenance', 'statuses']];
    const selects = {};
    const bar = h('div', { class: 'toolbar', role: 'group', 'aria-label': 'Filter the dependency twin' });
    defs.forEach(function (d) {
      const opts = first.options[d[3]];
      const sel = h('select', { id: 'tw-' + d[0], disabled: !opts.length }, h('option', { value: '' }, d[2]), opts.map(function (o) { return h('option', { value: o.value }, o.label); }));
      sel.addEventListener('change', function () { filters[d[0]] = sel.value; update(); });
      selects[d[0]] = sel;
      bar.appendChild(h('label', { class: 'field', for: 'tw-' + d[0] }, h('span', null, d[1]), sel));
    });
    const reset = h('button', { type: 'button', class: 'btn' }, 'Clear filters');
    reset.addEventListener('click', function () { Object.keys(filters).forEach(function (k) { filters[k] = ''; selects[k].value = ''; }); update(); });
    bar.appendChild(h('div', { class: 'field' }, h('span', { 'aria-hidden': 'true' }, ' '), reset));
    el.appendChild(bar);
    const summary = h('p', { class: 'tw-summary', 'aria-live': 'polite' });
    el.appendChild(summary);

    // Graph card
    const legend = h('ul', { class: 'tw-legend', 'aria-label': 'Line styles' }, STATUSES.map(function (st) {
      const sw = s('svg', { class: 'tw-sw', width: 34, height: 10, viewBox: '0 0 34 10', 'aria-hidden': 'true', focusable: 'false' });
      s('path', { d: 'M1 5 H33', class: 'tw-edge tw-e-' + st }, sw);
      return h('li', null, sw, st);
    }));
    const status = h('p', { class: 'tw-status', role: 'status' });
    const canvas = h('div', { class: 'tw-canvas' });
    const detail = h('div', { class: 'tw-detail', 'aria-live': 'polite' });
    el.appendChild(h('div', { class: 'card tw-graph-card' },
      h('div', { class: 'card-head' }, h('h2', null, 'Graph'), legend),
      h('p', { class: 'small muted' }, 'Read left to right: each item, then what it depends on. Power and cooling lines also run from consumer to provider. Arrow keys move between nodes, Enter or Space shows a node\'s links, Escape clears.'),
      status, h('div', { class: 'tw-graph' }, canvas, detail)));

    const tables = h('div', { class: 'section' });
    el.appendChild(tables);
    el.appendChild(notesCard(first));

    let timer = null;
    function update() {
      const m = model(data, filters);
      const n = m.nodes.length, e = m.edges.length;
      summary.textContent = n || e ? 'Showing ' + fmtN(n) + ' of ' + fmtN(m.total.nodes) + ' nodes and ' + fmtN(e) + ' of ' + fmtN(m.total.edges) + ' edges.' : 'No node or edge matches these filters.';
      clear(canvas); clear(detail);
      if (timer) clearTimeout(timer);
      if (!n) { status.textContent = 'Nothing to draw for these filters. Clear a filter to see more.'; }
      else if (!m.draw) { status.textContent = 'The graph draws up to ' + fmtN(m.graphMax) + ' nodes and these filters match ' + fmtN(n) + '. Pick a site, zone or service to draw it; the tables below list everything.'; }
      else {
        // Loading state: layout of a few hundred nodes can take a moment on a slow machine.
        status.textContent = 'Drawing the graph…';
        timer = setTimeout(function () { timer = null; drawGraph(m, canvas, detail); status.textContent = ''; }, 0);
      }
      clear(tables);
      tables.appendChild(h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Dependency table'), h('span', { class: 'muted small' }, 'Every edge in the filter, as text')),
        pagedTable('Dependencies: from, relation, to, provenance', [
          { label: 'From', get: function (r) { return [r.sourceName, h('span', { class: 'sub mono' }, r.source)]; }, cls: 'tw-name' },
          { label: 'Relation', get: function (r) { return r.kind; }, cls: 'tw-nw' },
          { label: 'To', get: function (r) { return [r.targetName, h('span', { class: 'sub mono' }, r.target)]; }, cls: 'tw-name' },
          { label: 'Provenance', get: function (r) { return prov(r.status); } },
          { label: 'Confidence', get: function (r) { return r.confidence; }, cls: 'tw-nw' },
          { label: 'Source record', get: function (r) { return h('span', { class: 'mono' }, r.sourceRecordId); } },
          { label: 'Collected', get: function (r) { return r.collected; }, cls: 'tw-nw' },
          { label: 'Owner', get: function (r) { return r.owner; }, cls: 'tw-nw' }
        ], m.edges, 'No edge matches these filters.')));
      tables.appendChild(h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Nodes'), h('span', { class: 'muted small' }, 'Assets and imported records in the filter')),
        pagedTable('Nodes: name, kind, site, zone, provenance', [
          { label: 'Name', get: function (r) { return [r.name, h('span', { class: 'sub mono' }, r.id)]; }, cls: 'tw-name' },
          { label: 'Kind', get: function (r) { return r.kind; }, cls: 'tw-nw' },
          { label: 'Site', get: function (r) { return str(r.site); }, cls: 'tw-nw' },
          { label: 'Zone', get: function (r) { return str(r.zone); }, cls: 'tw-nw' },
          { label: 'Criticality', get: function (r) { return r.criticality; }, cls: 'tw-nw' },
          { label: 'Provenance', get: function (r) { return prov(r.status); } },
          { label: 'Owner', get: function (r) { return r.owner; }, cls: 'tw-nw' },
          { label: 'Notes', get: function (r) { return r.note; } }
        ], m.nodes, 'No node matches these filters.')));
    }
    update();
  }

  function notesCard(m) {
    const gapList = m.gaps.length ? h('ul', { class: 'mini-list' }, m.gaps.map(function (g) {
      return h('li', null, h('span', { class: 'grow' }, h('strong', null, GAP_TEXT[str(g.kind)] || str(g.kind)), h('span', { class: 'sub muted small' }, str(g.reason))));
    })) : h('p', { class: 'muted' }, 'No gaps recorded.');
    const conflictList = m.conflicts.length ? h('ul', { class: 'mini-list' }, m.conflicts.map(function (c) {
      return h('li', null, h('span', { class: 'grow' }, h('span', { class: 'mono' }, str(c.a)), ' and ', h('span', { class: 'mono' }, str(c.b)), ' share a ' + (str(c.field) || 'identity') + ' value but no approved reconcile entry, so they stay separate.'));
    })) : h('p', { class: 'muted' }, 'No conflicts recorded.');
    const groupList = m.redundancyGroups.length ? h('ul', { class: 'mini-list' }, m.redundancyGroups.map(function (g) {
      return h('li', null, h('span', { class: 'grow' }, h('span', { class: 'mono' }, str(g.id)), ' ' + (str(g.mode) === 'any' ? 'any one member is enough' : 'every member is needed') + ': ' + arr(g.members).map(str).join(', ')));
    })) : h('p', { class: 'muted' }, 'No redundancy group declared. VSAT does not infer redundancy from device counts.');
    return h('div', { class: 'grid grid-3 section tw-notes' },
      h('div', { class: 'card' }, h('h2', null, 'Gaps (' + fmtN(m.gaps.length) + ')'), gapList),
      h('div', { class: 'card' }, h('h2', null, 'Conflicts (' + fmtN(m.conflicts.length) + ')'), conflictList),
      h('div', { class: 'card' }, h('h2', null, 'Redundancy groups (' + fmtN(m.redundancyGroups.length) + ')'), groupList));
  }

  function drawGraph(m, canvas, detail) {
    const cols = [];
    m.nodes.forEach(function (n) { (cols[n.layer] = cols[n.layer] || []).push(n); });
    const rows = Math.max.apply(null, cols.map(function (c) { return c.length; }));
    const W = cols.length * COLW - (COLW - BOXW) + PAD * 2, H = rows * ROWH - (ROWH - BOXH) + PAD * 2;
    const pos = new Map(m.nodes.map(function (n) { return [n.id, { x: PAD + n.layer * COLW, y: PAD + n.row * ROWH, n: n }]; }));
    const svg = s('svg', { class: 'tw-svg', width: W, height: H, viewBox: '0 0 ' + W + ' ' + H, role: 'group', 'aria-label': 'Dependency graph, ' + m.nodes.length + ' nodes and ' + m.edges.length + ' edges', focusable: 'false' });
    const ge = s('g', { 'aria-hidden': 'true' }, svg);
    const edgeEls = [];
    m.edges.forEach(function (e) {
      const d = ends(e), a = pos.get(d.consumer), b = pos.get(d.provider);
      const x1 = a.x + BOXW, y1 = a.y + BOXH / 2, x2 = b.x, y2 = b.y + BOXH / 2;
      const bend = Math.max(40, Math.abs(x2 - x1) / 2);
      const p = s('path', { d: 'M' + x1 + ' ' + y1 + ' C' + (x1 + bend) + ' ' + y1 + ' ' + (x2 - bend) + ' ' + y2 + ' ' + x2 + ' ' + y2, class: 'tw-edge tw-e-' + e.status }, ge);
      s('title', null, p, e.sourceName + ' ' + e.kind + ' ' + e.targetName + ' (' + e.label + ')');
      if (e.dashed) s('text', { x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 4, class: 'tw-elabel' }, ge, 'unknown');
      edgeEls.push({ e: e, el: p });
    });
    const gn = s('g', null, svg);
    const nodeEls = new Map();
    m.nodes.forEach(function (n) {
      const p = pos.get(n.id);
      const g = s('g', { class: 'tw-node' + (n.missing ? ' tw-missing' : ''), tabindex: '-1', role: 'button', 'aria-pressed': 'false', 'data-id': n.id,
        'aria-label': n.name + ', ' + (n.missing ? 'missing dependency' : n.kind) + ', ' + n.status + (n.note && !n.missing ? ', ' + n.note : '') }, gn);
      s('rect', { x: p.x, y: p.y, width: BOXW, height: BOXH, class: 'tw-box' }, g);
      s('text', { x: p.x + 9, y: p.y + 15, class: 'tw-t1' }, g, fit(n.missing ? 'missing: ' + n.name : n.name, 30));
      s('text', { x: p.x + 9, y: p.y + 29, class: 'tw-t2' }, g, fit(n.kind + ' · ' + n.status + (n.note && !n.missing ? ' · ' + n.note.split(' ')[0] : ''), 36));
      s('title', null, g, n.name + ' (' + n.id + ')');
      nodeEls.set(n.id, g);
    });
    canvas.appendChild(svg);

    let current = m.nodes[0].id, selected = null;
    nodeEls.get(current).setAttribute('tabindex', '0');
    function focusNode(id) {
      if (!nodeEls.has(id)) return;
      nodeEls.get(current).setAttribute('tabindex', '-1');
      current = id;
      const g = nodeEls.get(id);
      g.setAttribute('tabindex', '0');
      g.focus();
    }
    function select(id) {
      if (selected && nodeEls.has(selected)) nodeEls.get(selected).setAttribute('aria-pressed', 'false');
      selected = id;
      svg.classList.toggle('has-sel', !!id);
      nodeEls.forEach(function (g) { g.classList.remove('tw-sel', 'tw-near'); });
      edgeEls.forEach(function (x) { x.el.classList.toggle('tw-hi', !!id && (x.e.source === id || x.e.target === id)); });
      clear(detail);
      if (!id) return;
      const g = nodeEls.get(id);
      g.classList.add('tw-sel'); g.setAttribute('aria-pressed', 'true');
      const n = pos.get(id).n;
      const needs = [], neededBy = [];
      m.edges.forEach(function (e) {
        const d = ends(e);
        if (d.consumer === id) needs.push({ e: e, other: d.provider });
        else if (d.provider === id) neededBy.push({ e: e, other: d.consumer });
      });
      function list(title, items) {
        return [h('h4', null, title + ' (' + items.length + ')'), items.length ? h('ul', { class: 'tw-links' }, items.map(function (x) {
          if (nodeEls.has(x.other)) nodeEls.get(x.other).classList.add('tw-near');
          const b = h('button', { type: 'button', class: 'linklike' }, pos.get(x.other).n.name);
          b.addEventListener('click', function () { focusNode(x.other); select(x.other); });
          return h('li', null, b, ' ', h('span', { class: 'muted small' }, x.e.kind + ', '), prov(x.e.status));
        })) : h('p', { class: 'muted small' }, 'None in this filter.')];
      }
      detail.appendChild(h('div', { class: 'tw-detail-in' },
        h('h3', null, n.name),
        h('p', { class: 'mono small tw-id' }, n.id),
        h('p', { class: 'small' }, (n.missing ? 'missing dependency' : n.kind) + ', ', prov(n.status), [n.site ? ', site ' + n.site : '', n.zone ? ', zone ' + n.zone : '', n.criticality ? ', criticality ' + n.criticality : '', n.owner ? ', owner ' + n.owner : ''].join('')),
        n.note ? h('p', { class: 'small tw-note' }, n.note) : null,
        list('Depends on', needs), list('Needed by', neededBy)));
    }
    gn.addEventListener('click', function (ev) {
      const g = ev.target.closest ? ev.target.closest('.tw-node') : null;
      if (!g) return;
      const id = g.getAttribute('data-id');
      focusNode(id); select(selected === id ? null : id);
    });
    gn.addEventListener('keydown', function (ev) {
      const p = pos.get(current), col = cols[p.n.layer];
      let to = null;
      if (ev.key === 'ArrowDown') to = col[Math.min(col.length - 1, p.n.row + 1)];
      else if (ev.key === 'ArrowUp') to = col[Math.max(0, p.n.row - 1)];
      else if (ev.key === 'ArrowRight' && cols[p.n.layer + 1]) to = cols[p.n.layer + 1][Math.min(cols[p.n.layer + 1].length - 1, p.n.row)];
      else if (ev.key === 'ArrowLeft' && p.n.layer > 0) to = cols[p.n.layer - 1][Math.min(cols[p.n.layer - 1].length - 1, p.n.row)];
      else if (ev.key === 'Home') to = col[0];
      else if (ev.key === 'End') to = col[col.length - 1];
      else if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); select(selected === current ? null : current); return; }
      else if (ev.key === 'Escape') { select(null); return; }
      else return;
      ev.preventDefault();
      if (to) focusNode(to.id);
    });
  }

  return { model: model, render: render, NONE: NONE, GRAPH_MAX: GRAPH_MAX };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = VsatTwinView;
if (typeof window !== 'undefined' && window.VsatViews) window.VsatViews.register('twin', 'Dependencies', VsatTwinView.render);
