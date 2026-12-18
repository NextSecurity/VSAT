/* VSAT evidence and provenance view (v3 Task 17). Reads results.provenance, results.evidenceManifest
 * (a replay: the input package's manifest, not checked) and results.verify (a -VerifyEvidence run:
 * verify.json, the only source of a signature state). model(data) is pure (no DOM), so
 * tests/js/evidence-view.test.mjs runs it under node.
 * Security: all data is untrusted. DOM is built with createElement/textContent and an attribute
 * allow-list only; no HTML parsing, no dynamic code, no network, no storage. */
var VsatEvidenceView = (function () {
  'use strict';
  const SAFE = /^(?:class|id|role|tabindex|title|scope|aria-[a-z]+|data-[a-z-]+)$/;
  // Kept equal to docs/usage.md "Signing and verifying evidence" (a node test checks it).
  const COMMANDS = {
    verify: '.\\vsat.ps1 -VerifyEvidence .\\assessment.vsat.zip -TrustedSigners .\\allowed_signers -Cli',
    ssh: 'ssh-keygen -Y verify -f allowed_signers -I <principal> -n vsat-evidence -s assessment.vsat.zip.sig < assessment.vsat.zip.sigstatement.json'
  };
  const DIGESTS = [
    ['rawEvidence', 'Raw evidence', 'evidence.json bytes'],
    ['normalizedFacts', 'Normalized facts', 'assets and relationships, canonical JSON'],
    ['results', 'Results', 'results.json bytes'],
    ['catalog', 'ATT&CK catalog', 'catalog embedded in the VSAT build'],
    ['rules', 'Rule pack', 'rules embedded in the VSAT build']
  ];
  const STATEMENT = 'A signature proves the package is unchanged since signing and that the signer held the key. It says nothing about whether the assessment is complete or the source systems reported truthfully.';

  function str(v) { return v === null || v === undefined ? '' : String(v); }
  function arr(v) { return Array.isArray(v) ? v : []; }
  function obj(v) { return v && typeof v === 'object' && !Array.isArray(v) ? v : null; }
  function when(v) { return str(v).replace('T', ' ').replace(/Z$/, ' UTC'); }

  // ------------------------------------------------------------------ model (pure)
  function provenanceOf(prov, V) {
    const state = str(prov && prov.state);
    if (state === 'legacy-unsigned') {
      return { state: state, tone: 'warn', title: 'Unverified provenance (legacy, unsigned)', text: 'The input had no evidence manifest: a VSAT 2.x package, a -CollectOnly package or a plain evidence.json. ' + (V
        ? '-VerifyEvidence checked its files against the package\'s manifest.json; there is no evidence manifest or signature to check beyond that.'
        : 'The replay checked evidence.json against manifest.json where one exists, nothing more.') + ' Unsigned is not a failure; it means there is no signature to check.' };
    }
    if (state === 'manifest-unsigned' || (state === 'signed' && !V)) {
      return V
        ? { state: 'manifest-unsigned', tone: 'info', title: 'Evidence manifest checked, not signed', text: '-VerifyEvidence checked every file against the package\'s evidence manifest. The package carries no signature. Unsigned is not a failure: signing is optional.' }
        : { state: 'manifest-unsigned', tone: 'info', title: 'Evidence manifest present, not checked', text: 'This replay read the package\'s evidence manifest but did not check its digests or any signature. Run -VerifyEvidence on the package to check both. Unsigned is not a failure: signing is optional.' };
    }
    if (state === 'signed' && V) {
      const sig = str(prov.signature);
      return sig === 'trusted'
        ? { state: state, tone: 'ok', title: 'Signed by a trusted signer', text: 'The signature was checked in this run against the -TrustedSigners file. It proves integrity and key possession only.' }
        : { state: state, tone: 'warn', title: 'Signed, self-asserted (not trusted)', text: 'The signature was checked in this run, but no -TrustedSigners file was given, so nothing ties the key to a signer you trust.' };
    }
    return { state: 'fresh', tone: 'info', title: 'Collected in this run', text: 'These results come from a fresh collection, not a replayed package. The package digests are in evidence-manifest.json, beside this report and inside assessment.vsat.zip. results.json cannot hold them, because that list includes results.json itself. Run -VerifyEvidence on the zip to check it.' };
  }

  function signatureOf(V) {
    const s = obj(V.signature) || {};
    const st = str(s.state) || 'absent';
    const legacy = str(V.outcome) === 'legacy';
    const T = {
      trusted: ['ok', 'Trusted', 'The signature verifies, and the key is listed in the -TrustedSigners file given to this check, valid at the package\'s creation time.'],
      'self-asserted': ['warn', 'Self-asserted, not trusted', 'The signature verifies with the key named in the signed statement, but no -TrustedSigners file was given. Anyone can make a key; nothing here ties it to a signer you trust.'],
      absent: ['info', 'Not signed', legacy ? 'VSAT 2.x packages have no signature. This is not a failure.' : 'No signature beside the package. This is not a failure: signing is optional.'],
      invalid: ['bad', 'Does not verify', str(s.reason) || 'The signature check failed.']
    }[st] || ['bad', st, str(s.reason)];
    const rows = [];
    if (s.fingerprint) rows.push(['Key fingerprint', str(s.fingerprint), true]);
    if (s.keyType) rows.push(['Key type', str(s.keyType), false]);
    if (s.principal) rows.push(['Principal', str(s.principal), false]);
    if (s.signedUtc) rows.push(['Signing time', when(s.signedUtc) + ' (signing time asserted by signer, not trusted)', false]);
    if (s.verifyTimeUtc) rows.push(['Key validity checked at', when(s.verifyTimeUtc) + ' (package creation time)', false]);
    if (s.statementSha256) rows.push(['Signed statement sha256', str(s.statementSha256), true]);
    rows.push(['Trusted signers file', s.trustedSigners ? 'given' : 'not given', false]);
    return { state: st, tone: T[0], title: T[1], text: T[2], rows: rows };
  }

  function integrityOf(V) {
    const I = obj(V.integrity) || {};
    const st = str(I.state);
    const n = Number(I.checkedFiles) || 0;
    const problems = arr(I.problems).map(function (p) { return { code: str(obj(p) && p.code), detail: str(obj(p) && p.detail) }; });
    let tone = 'ok', title = 'Files match', text = n + ' listed files match the evidence manifest, and the package holds no unlisted entry.';
    if (st === 'legacy') { tone = 'info'; title = 'Files match (2.x manifest)'; text = n + ' files match the package\'s manifest.json. A 2.x package has no evidence manifest, so normalized, catalog and rule digests do not exist for it.'; }
    else if (st !== 'ok') { tone = 'bad'; title = 'Files do not match'; text = 'The check found ' + problems.length + ' problem' + (problems.length === 1 ? '' : 's') + '. Nothing was replayed from this package.'; }
    const d = obj(I.digests);
    return { state: st, tone: tone, title: title, text: text, problems: problems, recomputed: d ? DIGESTS.filter(function (x) { return d[x[0]]; }).map(function (x) { return { key: x[0], label: x[1], value: str(d[x[0]]) }; }) : [], recomputeNote: d ? str(d.note) : '' };
  }

  function manifestOf(EM, V) {
    if (!EM) return null;
    if (str(EM.status) === 'unreadable') return { source: 'unreadable', sourceText: str(EM.note) || 'The package\'s evidence manifest could not be read.' };
    const checked = !!V;
    const rec = checked ? obj(obj(V.integrity) && V.integrity.digests) || {} : {};
    const filesOk = checked && str(V.integrity && V.integrity.state) === 'ok';
    const d = obj(EM.digests) || {};
    const parent = obj(EM.parent);
    return {
      source: checked ? 'checked' : 'unchecked',
      sourceText: checked
        ? 'From the package\'s evidence-manifest.json, checked by -VerifyEvidence in this run.'
        : 'From the replayed package\'s evidence-manifest.json. Not checked in this run: run -VerifyEvidence on the package to check these digests.',
      meta: [
        ['Run ID', str(EM.runId)],
        ['Created', when(EM.createdUtc)],
        ['Tool', [str(obj(EM.tool) && EM.tool.name), str(obj(EM.tool) && EM.tool.version)].filter(Boolean).join(' ')],
        ['Classification', str(EM.classification)],
        ['Access', str(EM.accessRestriction)]
      ].filter(function (r) { return r[1]; }),
      digests: DIGESTS.map(function (x) {
        let check = 'not checked in this run';
        if (checked) {
          if (x[0] === 'rawEvidence' || x[0] === 'results') check = filesOk ? 'matches the zipped file' : 'not compared';
          else check = rec[x[0]] ? 'recomputed: ' + str(rec[x[0]]) : 'not compared';
        }
        return { key: x[0], label: x[1], help: x[2], value: str(d[x[0]]), check: check };
      }),
      files: arr(EM.files).map(function (f) { f = obj(f) || {}; return { name: str(f.name), role: str(f.role), bytes: str(f.bytes), sha256: str(f.sha256) }; }),
      failures: arr(EM.collectionFailures).map(function (f) { f = obj(f) || {}; return { collector: str(f.collector), endpoint: str(f.endpoint), status: str(f.status), error: str(f.error) }; }),
      signoffs: arr(EM.signoffs).map(function (s) { s = obj(s) || {}; return { ruleId: str(s.ruleId), asset: str(s.asset), reviewer: str(s.reviewer), decision: str(s.decision), date: str(s.dateUtc), ref: str(s.evidenceRef) }; }),
      parent: parent ? { manifestSha256: str(parent.manifestSha256), method: str(parent.redactionMethod) } : null
    };
  }

  function model(data) {
    const D = obj(data) || {};
    // A signature is shown only from a verify report of this run, never from provenance alone.
    const V = obj(D.verify) && str(D.verify.format) === 'vsat-verify/1' ? D.verify : null;
    const EM = V ? obj(V.evidenceManifest) : obj(D.evidenceManifest);
    const status = obj(D.status) || {};
    return {
      provenance: provenanceOf(obj(D.provenance), V),
      verified: !!V,
      outcome: V ? str(V.outcome) : '',
      signature: V ? signatureOf(V) : null,
      integrity: V ? integrityOf(V) : null,
      assessment: V
        ? { status: str(V.assessmentStatus) || 'not recorded', source: 'Read from the package\'s manifest.json, which the integrity check covered.' }
        : { status: str(status.label) || 'not recorded', source: 'The status of this report\'s results.' },
      manifest: manifestOf(EM, V),
      package: V ? { name: str(V.package), sha256: str(V.packageSha256), receipt: str(V.receipt), verifiedUtc: when(V.verifiedUtc) } : null,
      timestamp: V && obj(V.timestamp) ? { file: str(V.timestamp.file), sha256: str(V.timestamp.sha256), note: str(V.timestamp.note) || 'timestamp token present, not verified by VSAT' } : null,
      statement: V && V.note ? str(V.note) : STATEMENT,
      howTo: {
        commands: [
          { label: 'Check the package and its signature with VSAT (exit 0 trusted; 2 unsigned, self-asserted or 2.x; 3 changed, wrong or stale key)', command: COMMANDS.verify },
          { label: 'Check the signature without VSAT, then compare the statement\'s manifestSha256 with the sha256 of evidence-manifest.json inside the zip', command: COMMANDS.ssh }
        ]
      }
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
  function state(tone, title) { return h('span', { class: 'ev-state ev-' + tone }, title); }
  function kv(rows) {
    return h('dl', { class: 'kv ev-kv' }, rows.map(function (r) { return [h('dt', null, r[0]), h('dd', { class: r[2] ? 'mono ev-hash' : null }, r[1])]; }));
  }
  function table(label, cols, rows) {
    return h('div', { class: 'table-wrap ev-table', role: 'region', 'aria-label': label, tabindex: '0' },
      h('table', null,
        h('thead', null, h('tr', null, cols.map(function (c) { return h('th', { scope: 'col' }, c[0]); }))),
        h('tbody', null, rows.map(function (r) { return h('tr', null, cols.map(function (c) { return h('td', { class: c[2] ? 'mono ev-hash' : null }, r[c[1]]); })); }))));
  }
  function block(title, tone, stateText, body) {
    return h('div', { class: 'card ev-block' }, h('h2', null, title), h('p', { class: 'ev-head' }, state(tone, stateText)), body);
  }

  function render(el, data) {
    const m = model(data);
    el.appendChild(h('div', { class: 'page-head' }, h('div', null,
      h('h1', null, 'Evidence'),
      h('p', null, 'Where these results came from, whether the package was checked, and how to check it yourself.'))));

    const p = m.provenance;
    el.appendChild(h('div', { class: 'ev-grid' },
      block('Provenance', p.tone, p.title, h('p', null, p.text)),
      m.signature
        ? block('Signature', m.signature.tone, m.signature.title, h('p', null, m.signature.text))
        : block('Signature', 'neutral', 'Not checked in this run', h('p', null, 'This report shows a signature state only from a -VerifyEvidence check. Run one to see whether the package is signed and by whom.')),
      m.integrity
        ? block('Integrity', m.integrity.tone, m.integrity.title, [h('p', null, m.integrity.text),
          m.integrity.problems.length ? h('ul', { class: 'ev-problems' }, m.integrity.problems.map(function (x) { return h('li', null, h('code', null, x.code), ' ', x.detail); })) : null])
        : block('Integrity', 'neutral', 'Not checked in this run', h('p', null, 'Only -VerifyEvidence checks every file against the evidence manifest.')),
      block('Assessment completeness', 'neutral', m.assessment.status, h('p', null, m.assessment.source + ' Completeness is separate from the signature: a valid signature does not make an incomplete assessment complete.'))));

    el.appendChild(h('p', { class: 'ev-statement' }, m.statement));

    if (m.package) {
      el.appendChild(h('div', { class: 'card' }, h('h2', null, 'Checked package and signature'), kv([
        ['Package', m.package.name, false], ['Package sha256', m.package.sha256, true], ['Receipt', m.package.receipt, true], ['Checked at', m.package.verifiedUtc, false]
      ].concat(m.timestamp ? [['Timestamp token', m.timestamp.file + ': ' + m.timestamp.note, false], ['Token sha256', m.timestamp.sha256, true]] : [], m.signature.rows).filter(function (r) { return r[1]; }))));
    }

    const M = m.manifest;
    if (!M) {
      el.appendChild(h('div', { class: 'card' }, h('h2', null, 'Evidence manifest'), h('p', null, m.provenance.state === 'fresh'
        ? 'Not in results.json for a fresh run. Open evidence-manifest.json beside this report, or run -VerifyEvidence on assessment.vsat.zip.'
        : 'The input package has no evidence manifest.')));
    }
    else if (M.source === 'unreadable') {
      el.appendChild(h('div', { class: 'notice notice-warn', role: 'status' }, h('strong', null, 'Evidence manifest unreadable'), ' ', M.sourceText));
    }
    else {
      el.appendChild(h('div', { class: 'card ev-manifest' }, h('h2', null, 'Evidence manifest'),
        h('p', { class: 'ev-source' }, state(M.source === 'checked' ? 'ok' : 'neutral', M.source === 'checked' ? 'Checked' : 'Not checked'), ' ', M.sourceText),
        kv(M.meta.map(function (r) { return [r[0], r[1], false]; })),
        h('h3', null, 'Digests'),
        table('Digests', [['Digest', 'label'], ['Covers', 'help'], ['sha256', 'value', true], ['In this run', 'check']], M.digests),
        m.integrity && m.integrity.recomputeNote ? h('p', { class: 'muted small' }, m.integrity.recomputeNote) : null,
        h('details', { class: 'ev-files' }, h('summary', null, 'Files in the package (' + M.files.length + ')'),
          table('Files in the package', [['File', 'name'], ['Role', 'role'], ['Bytes', 'bytes'], ['sha256', 'sha256', true]], M.files))));

      el.appendChild(h('div', { class: 'ev-grid ev-grid-2' },
        h('div', { class: 'card' }, h('h2', null, 'Collection failures (' + M.failures.length + ')'), M.failures.length
          ? table('Collection failures', [['Collector', 'collector'], ['Endpoint', 'endpoint'], ['Status', 'status'], ['Error', 'error']], M.failures)
          : h('p', { class: 'muted' }, 'None recorded: every collector reported ok.')),
        h('div', { class: 'card' }, h('h2', null, 'Operator sign-offs (' + M.signoffs.length + ')'), M.signoffs.length
          ? table('Operator sign-offs', [['Rule', 'ruleId'], ['Asset', 'asset'], ['Reviewer', 'reviewer'], ['Decision', 'decision'], ['Date', 'date'], ['Reference', 'ref']], M.signoffs)
          : h('p', { class: 'muted' }, 'No sign-offs in the scope file.'))));

      if (M.parent) {
        el.appendChild(h('div', { class: 'card' }, h('h2', null, 'Redacted copy'),
          h('p', null, 'This package is a redacted copy. It names its parent by digest and holds no mapping back to the original names.'),
          kv([['Parent manifest sha256', M.parent.manifestSha256, true], ['Redaction method', M.parent.method, false]])));
      }
    }

    el.appendChild(h('div', { class: 'card' }, h('h2', null, 'How to verify'),
      h('p', null, 'Run these on a copy of the package, offline. Both need the OpenSSH client with ssh-keygen -Y (OpenSSH 8.1 or later). Full details: docs/usage.md, "Signing and verifying evidence".'),
      h('ol', { class: 'ev-steps' }, m.howTo.commands.map(function (c) {
        return h('li', null, h('p', null, c.label), h('pre', { class: 'ev-cmd', tabindex: '0', role: 'region', 'aria-label': 'Command' }, h('code', null, c.command)));
      }))));
  }

  return { model: model, render: render };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = VsatEvidenceView;
if (typeof window !== 'undefined' && window.VsatViews) window.VsatViews.register('evidence', 'Evidence', VsatEvidenceView.render);
