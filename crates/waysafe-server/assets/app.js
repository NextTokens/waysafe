(function () {
  const STAGES = [
    ['queued', 'Queued'],
    ['cloning', 'Cloning'],
    ['inventory', 'SHA-256 Snapshot'],
    ['research', 'AI Research'],
    ['adjudication', 'Evidence Verify'],
    ['judge', 'Adversarial Judge'],
    ['completed', 'Complete'],
  ];

  // Accurate excerpt from a real repository audit of steveukx/git-js commit
  // 7ae7537 (102-file repo, pre-patch CVE-2026-28292).
  const DEMO_REPORT = {
    id: 'demo-cve-2026-28292',
    repoUrl: 'https://github.com/steveukx/git-js',
    owner: 'steveukx',
    repo: 'git-js (commit 7ae7537 — pre-patch audit)',
    status: 'completed',
    events: [
      { at: '2026-12-21T00:59:10Z', stage: 'inventory', message: 'Hashed 102 manifest files (commit 7ae7537).' },
      { at: '2026-12-21T01:01:20Z', stage: 'research', message: 'AI researcher analyzed repository and traced public APIs to child_process.spawn.' },
      { at: '2026-12-21T01:02:05Z', stage: 'adjudication', message: 'Independent verifier confirmed 10/10 cited paths, lines, and snippets against snapshot.' },
      { at: '2026-12-21T01:04:17Z', stage: 'completed', message: 'Adversarial judge independently confirmed 2/2 candidates (0 rejected).' }
    ],
    report: {
      runId: 'demo-cve-2026-28292',
      runStatus: 'complete',
      runStatusReasons: [],
      manifest: { fileCount: 102, totalBytes: 174028 },
      judges: { judged: 2, confirmed: 2, rejected: 0, inconclusive: 0, skipped: 0, refusals: 0, errors: 0 },
      findings: [
        {
          id: '7b3b8182860bc1c8',
          title: 'Bypass of blockUnsafeOperationsPlugin protocol.allow protection (CVE-2026-28292)',
          category: 'Argument Injection',
          cwe: 'CWE-88',
          severity: 'high',
          confidence: 0.95,
          status: 'triaged',
          description: 'preventProtocolOverride tests /^\\s*protocol(.[a-z]+)?.allow/ without the case-insensitive /i flag, and isConfigSwitch only checks standalone "-c". Mixed-case Git config keys (Protocol.allow=always) and inline forms (-cprotocol.allow=always, --config=protocol.allow=always) bypass the guard and reach child_process.spawn.',
          attackScenario: 'An attacker passes mixed-case protocol.allow or inline --config/-c flags alongside an ext:: remote URL to git.clone() or git.raw(), bypassing default allowUnsafeProtocolOverride=false protection.',
          remediation: 'Match protocol.*.allow case-insensitively (/i) across standalone and inline -c/--config forms and insert "--" before positional arguments in cloneTask.',
          evidence: [
            { kind: 'data_flow', file: 'lib/plugins/block-unsafe-operations-plugin.ts', line: 24, detail: 'Case-sensitive regex lacks /i flag.', snippet: 'if (!/^\\s*protocol(.[a-z]+)?.allow/.test(next)) {' },
            { kind: 'source', file: 'lib/tasks/clone.ts', line: 41, detail: 'cloneTask appends repo and directory without "--".', snippet: 'commands.push(repo);' },
            { kind: 'sink', file: 'lib/runners/git-executor-chain.ts', line: 211, detail: 'Bypassed arguments passed directly to child_process.spawn.', snippet: 'const spawned = spawn(command, args, spawnOptions);' }
          ],
          validation: [
            { validator: 'independent-evidence-adjudicator', verdict: 'confirmed', verifierConfidence: 0.7, rationale: 'Verified 5 cited paths, 5 lines, and 5 snippets against the SHA-256 run manifest snapshot.' },
            { validator: 'redteam-verifier', verdict: 'confirmed', rationale: '[advisory red-team verifier] Independently read block-unsafe-operations-plugin.ts, clone.ts, and git-executor-chain.ts; verified no alternate plugin mitigates mixed-case Protocol.allow or --config= bypasses.' }
          ]
        },
        {
          id: '06dec29a3b16aac6',
          title: 'Bypass of --upload-pack / -u / --exec guard via attached short options & abbreviations',
          category: 'Argument Injection',
          cwe: 'CWE-88',
          severity: 'high',
          confidence: 0.95,
          status: 'triaged',
          description: 'isCloneSwitch("u", arg) fails on attached short option values (e.g. -ush) due to the \\b word boundary check, line 15 has a /\\0g/ typo instead of /\\0/g, and preventUploadPack misses unambiguous Git long-option abbreviations (--upl=, --exe=, --rece=).',
          attackScenario: 'Untrusted positional arguments or options passed to git.clone / git.fetch / git.raw bypass blockUnsafeOperationsPlugin and invoke an attacker-chosen binary via git upload-pack/exec.',
          remediation: 'Reject any clone short-option cluster containing "u" regardless of attached characters, match unambiguous prefixes of --upload-pack/--receive-pack/--exec across all methods, and insert "--" before positional arguments.',
          evidence: [
            { kind: 'data_flow', file: 'lib/plugins/block-unsafe-operations-plugin.ts', line: 15, detail: 'isCloneSwitch fails on attached values and contains /\\0g/ typo.', snippet: "const token = arg.replace(/\\0g/, '').replace(/^(--no)?-{1,2}/, '');" },
            { kind: 'sink', file: 'lib/runners/git-executor-chain.ts', line: 211, detail: 'Args passed directly to child_process.spawn.', snippet: 'const spawned = spawn(command, args, spawnOptions);' }
          ],
          validation: [
            { validator: 'independent-evidence-adjudicator', verdict: 'confirmed', verifierConfidence: 0.7, rationale: 'Verified 5 cited paths, 5 lines, and 5 snippets against the SHA-256 run manifest snapshot.' },
            { validator: 'redteam-verifier', verdict: 'confirmed', rationale: '[advisory red-team verifier] Confirmed attached -u<cmd>, unambiguous long-option prefixes, and leading global -C option method-context bypasses reach spawn unmitigated.' }
          ]
        }
      ],
      limitations: [
        'Example output from a real repository audit of steveukx/git-js commit 7ae7537 (102-file repository, prior to the CVE-2026-28292 patch).',
        'Static and AI evidence remain triaged candidates until reproduced in an isolated authorized environment.'
      ]
    }
  };

  let activeFilter = 'all';
  let currentReport = null;
  let currentScanId = null;
  let currentScanToken = null;
  let eventSource = null;
  let pollTimer = null;
  let reportTtlHours = 72;
  let turnstileWidgetId = null;
  let turnstileToken = null;

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function showAlert(box, message, kind) {
    clear(box);
    box.className = 'alert ' + kind;
    box.appendChild(document.createTextNode(message));
    box.classList.remove('hidden');
  }

  function initTurnstile(siteKey) {
    const container = document.getElementById('turnstile-container');
    container.classList.remove('hidden');
    const renderWidget = () => {
      if (!window.turnstile || turnstileWidgetId !== null) return;
      turnstileWidgetId = window.turnstile.render(container, {
        sitekey: siteKey,
        theme: 'dark',
        callback: (token) => { turnstileToken = token; },
        'expired-callback': () => { turnstileToken = null; },
        'error-callback': () => { turnstileToken = null; },
      });
    };
    if (window.turnstile) {
      renderWidget();
      return;
    }
    const script = document.createElement('script');
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    script.async = true;
    script.defer = true;
    script.onload = renderWidget;
    document.head.appendChild(script);
  }

  async function loadConfig() {
    try {
      const res = await fetch('/api/config');
      const cfg = await res.json();
      if (cfg.reportTtlHours) reportTtlHours = cfg.reportTtlHours;
      const pill = document.getElementById('capacity-pill');
      if (!cfg.configured) {
        pill.className = 'pill warn';
        pill.textContent = 'Service not yet configured';
      } else if (cfg.remainingDailyTrials <= 0) {
        pill.className = 'pill warn';
        pill.textContent = 'Daily free slots full — join waitlist';
      } else {
        pill.className = 'pill ok';
        pill.textContent = cfg.remainingDailyTrials + ' / ' + cfg.maxDailyTrialScans + ' free scans left today';
      }
      document.getElementById('trial-limits-text').textContent =
        '1 free trial scan per user · Public GitHub repos up to ' +
        Math.round(cfg.maxRepoKb / 1024) + ' MB / ' + cfg.maxManifestFiles +
        ' files · Cloned source is deleted immediately after scanning; reports (including cited code snippets) expire automatically after ' +
        reportTtlHours + ' hours.';
      document.getElementById('engine-footer').textContent =
        'Snapshot-verified analysis · Reports auto-purged after ' + reportTtlHours + 'h';
      document.getElementById('report-disclaimer').textContent =
        'Automated static & AI security candidates — findings are unverified until independently reproduced in an isolated environment. Private report links expire automatically after ' +
        reportTtlHours + ' hours.';
      if (cfg.turnstileSiteKey) {
        initTurnstile(cfg.turnstileSiteKey);
      }
    } catch {
      document.getElementById('capacity-pill').textContent = 'Service ready';
    }
  }

  function renderStages(status) {
    const bar = document.getElementById('stages-bar');
    clear(bar);
    const order = STAGES.map(s => s[0]);
    const currentIdx = status === 'reporting' ? order.indexOf('judge') : order.indexOf(status);
    for (let i = 0; i < STAGES.length; i += 1) {
      const [key, label] = STAGES[i];
      let cls = 'stage';
      if (status === 'failed' && i === Math.max(0, currentIdx)) cls += ' failed';
      else if (status === 'completed') cls += ' done';
      else if (i < currentIdx) cls += ' done';
      else if (i === currentIdx) cls += ' active';
      bar.appendChild(el('span', { className: cls }, label));
    }
  }

  function renderEvents(events) {
    const box = document.getElementById('progress-log');
    clear(box);
    for (const ev of events || []) {
      const row = el('div', { className: 'log-row' });
      row.appendChild(el('strong', null, '[' + ev.stage + ']'));
      row.appendChild(document.createTextNode(ev.message));
      box.appendChild(row);
    }
    box.scrollTop = box.scrollHeight;
  }

  function judgeRecordOf(finding) {
    const list = finding.validation || [];
    for (let i = list.length - 1; i >= 0; i -= 1) {
      if (list[i].validator === 'redteam-verifier') return list[i];
    }
    return null;
  }

  function verifierRecordOf(finding) {
    const list = finding.validation || [];
    for (let i = list.length - 1; i >= 0; i -= 1) {
      if (list[i].verifierConfidence !== undefined) return list[i];
    }
    return null;
  }

  function severityPillClass(sev) {
    if (sev === 'critical' || sev === 'high') return 'pill danger';
    if (sev === 'medium') return 'pill warn';
    return 'pill info';
  }

  function scanAuthHeaders() {
    const headers = {};
    if (currentScanToken) headers['x-scan-token'] = currentScanToken;
    return headers;
  }

  async function downloadArtifact(scanId, format, ext) {
    const res = await fetch(
      '/api/scans/' + encodeURIComponent(scanId) + '/download/' + encodeURIComponent(format),
      { headers: scanAuthHeaders(), credentials: 'same-origin' },
    );
    if (!res.ok) {
      showAlert(document.getElementById('scan-error-box'), 'Could not download ' + format + ' report.', 'error');
      return;
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = scanId + '.' + ext;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  function renderFindings(report) {
    const container = document.getElementById('findings-container');
    clear(container);
    const active = (report.findings || []).filter(f => f.status !== 'rejected');
    const filtered = active.filter(f => {
      if (activeFilter === 'confirmed') {
        const j = judgeRecordOf(f);
        return f.status === 'validated' || (j && j.verdict === 'confirmed');
      }
      if (activeFilter === 'high') {
        return f.severity === 'critical' || f.severity === 'high';
      }
      return true;
    });

    if (filtered.length === 0) {
      container.appendChild(
        el('div', { className: 'alert' },
          active.length === 0
            ? 'No candidates survived independent snapshot evidence adjudication.'
            : 'No findings match the selected filter.'
        )
      );
      return;
    }

    for (const f of filtered) {
      const card = el('div', { className: 'finding' });
      const head = el('div', { className: 'finding-head' });
      head.appendChild(el('h3', { className: 'finding-title' }, f.title));
      const badges = el('div', { className: 'badges' });
      badges.appendChild(el('span', { className: severityPillClass(f.severity) }, String(f.severity).toUpperCase()));
      if (f.cwe) badges.appendChild(el('span', { className: 'pill' }, f.cwe));
      badges.appendChild(el('span', { className: 'pill info' }, f.status));
      const judge = judgeRecordOf(f);
      if (judge) {
        const jCls = judge.verdict === 'confirmed' ? 'pill ok' : judge.verdict === 'rejected' ? 'pill danger' : 'pill warn';
        badges.appendChild(el('span', { className: jCls }, 'Judge: ' + judge.verdict.toUpperCase()));
      }
      head.appendChild(badges);
      card.appendChild(head);

      const verifier = verifierRecordOf(f);
      const sink = (f.evidence || []).find(e => e.kind === 'sink' && e.file) || (f.evidence || []).find(e => e.file);
      const metaParts = [
        f.category,
        sink ? sink.file + ':' + (sink.line || '?') : 'no location',
        'submitter ' + Math.round((f.confidence || 0) * 100) + '%',
        verifier ? 'verifier ' + Math.round(verifier.verifierConfidence * 100) + '%' : null
      ].filter(Boolean);
      card.appendChild(el('div', { className: 'meta-line' }, metaParts.join('  ·  ')));

      card.appendChild(el('p', { style: 'margin:0 0 10px;font-size:14px;' }, f.description));

      card.appendChild(el('div', { className: 'section-title' }, 'Attack Scenario'));
      card.appendChild(el('p', { style: 'margin:0 0 10px;font-size:13.5px;color:#cbd5e1;' }, f.attackScenario));

      card.appendChild(el('div', { className: 'section-title' }, 'Remediation'));
      card.appendChild(el('p', { style: 'margin:0 0 10px;font-size:13.5px;color:#bbf7d0;' }, f.remediation));

      if (f.evidence && f.evidence.length > 0) {
        card.appendChild(el('div', { className: 'section-title' }, 'Snapshot-Verified Evidence'));
        for (const ev of f.evidence) {
          const item = el('div', { className: 'evidence-item' });
          const loc = el('div', null);
          loc.appendChild(el('span', { className: 'pill', style: 'margin-right:8px;padding:1px 7px;font-size:11px;' }, ev.kind));
          if (ev.file) {
            loc.appendChild(el('span', { className: 'evidence-loc' }, ev.file + (ev.line ? ':' + ev.line : '')));
          }
          item.appendChild(loc);
          item.appendChild(el('div', { style: 'margin-top:4px;color:var(--muted);' }, ev.detail));
          if (ev.snippet) {
            item.appendChild(el('pre', { className: 'snippet' }, ev.snippet));
          }
          card.appendChild(item);
        }
      }

      if (verifier) {
        const vBox = el('div', { className: 'judge-box' });
        vBox.appendChild(el('strong', null, 'Snapshot Verifier: '));
        vBox.appendChild(document.createTextNode(verifier.rationale));
        card.appendChild(vBox);
      }
      if (judge) {
        const jBox = el('div', { className: 'judge-box' });
        jBox.appendChild(el('strong', null, 'Adversarial Judge (' + judge.verdict + ', advisory): '));
        jBox.appendChild(document.createTextNode(judge.rationale));
        card.appendChild(jBox);
      }

      container.appendChild(card);
    }
  }

  function renderCompletedReport(scanData) {
    const report = scanData.report;
    if (!report) return;
    currentReport = report;
    const area = document.getElementById('report-area');
    area.classList.remove('hidden');

    const active = (report.findings || []).filter(f => f.status !== 'rejected');
    const rejected = (report.findings || []).length - active.length;
    const stats = document.getElementById('stats-grid');
    clear(stats);
    const cards = [
      ['Run Status', report.runStatus],
      ['Manifest Files', String(report.manifest ? report.manifest.fileCount : 0)],
      ['Candidates Retained', String(active.length)],
      ['Rejected (Unverified)', String(rejected)],
      ['Judge Confirmed', String(report.judges ? report.judges.confirmed : 0)],
      ['Judge Rejected', String(report.judges ? report.judges.rejected : 0)],
    ];
    for (const [label, val] of cards) {
      const s = el('div', { className: 'stat' });
      s.appendChild(el('div', { className: 'stat-label' }, label));
      s.appendChild(el('div', { className: 'stat-val' }, val));
      stats.appendChild(s);
    }

    const dlBar = document.getElementById('download-bar');
    clear(dlBar);
    if (!scanData.isDemo) {
      for (const [fmt, ext, label, cls] of [
        ['sarif', 'sarif', 'Download SARIF 2.1.0', 'btn btn-primary'],
        ['markdown', 'md', 'Download Markdown', 'btn btn-secondary'],
        ['json', 'json', 'Download JSON', 'btn btn-secondary'],
      ]) {
        const btn = el('button', { type: 'button', className: cls }, label);
        btn.addEventListener('click', () => { void downloadArtifact(scanData.id, fmt, ext); });
        dlBar.appendChild(btn);
      }
    }

    const fBar = document.getElementById('filter-bar');
    clear(fBar);
    for (const [key, label] of [['all', 'All Retained (' + active.length + ')'], ['confirmed', 'Judge Confirmed'], ['high', 'Critical / High']]) {
      const btn = el('button', { type: 'button', className: 'btn-secondary filter-btn' + (activeFilter === key ? ' active' : ''), style: 'padding:6px 12px;font-size:12.5px;' }, label);
      btn.addEventListener('click', () => {
        activeFilter = key;
        for (const b of fBar.querySelectorAll('button')) b.classList.remove('active');
        btn.classList.add('active');
        renderFindings(currentReport);
      });
      fBar.appendChild(btn);
    }

    renderFindings(report);

    const limBox = document.getElementById('limitations-box');
    clear(limBox);
    limBox.appendChild(el('div', { className: 'section-title', style: 'margin-top:0;' }, 'Coverage & Limitations'));
    const ul = el('ul', { style: 'margin:8px 0 0;padding-left:18px;font-size:13px;color:var(--muted);' });
    for (const item of report.limitations || []) {
      ul.appendChild(el('li', { style: 'margin-bottom:4px;' }, item));
    }
    limBox.appendChild(ul);
  }

  function stopStreaming() {
    if (eventSource) { eventSource.close(); eventSource = null; }
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  async function openScanView(scanId, accessToken) {
    stopStreaming();
    currentScanId = scanId;
    currentScanToken = accessToken || (window.location.hash ? decodeURIComponent(window.location.hash.slice(1)) : null);
    document.getElementById('landing-section').classList.add('hidden');
    document.getElementById('scan-view').classList.remove('hidden');
    document.getElementById('report-area').classList.add('hidden');
    document.getElementById('scan-error-box').classList.add('hidden');

    if (scanId === 'demo') {
      document.getElementById('scan-heading').textContent = DEMO_REPORT.owner + '/' + DEMO_REPORT.repo;
      document.getElementById('scan-subheading').textContent = 'Example repository audit (102-file repo, pre-patch CVE-2026-28292).';
      renderStages('completed');
      renderEvents(DEMO_REPORT.events);
      renderCompletedReport({ ...DEMO_REPORT, isDemo: true });
      return;
    }

    const refresh = async () => {
      const res = await fetch('/api/scans/' + encodeURIComponent(scanId), {
        headers: scanAuthHeaders(),
        credentials: 'same-origin',
      });
      if (res.status === 410) {
        showAlert(document.getElementById('scan-error-box'), 'This scan report has expired and has been automatically purged.', 'error');
        stopStreaming();
        return null;
      }
      if (!res.ok) {
        showAlert(document.getElementById('scan-error-box'), 'Scan not found or access link is invalid.', 'error');
        stopStreaming();
        return null;
      }
      const data = await res.json();
      document.getElementById('scan-heading').textContent = data.owner + '/' + data.repo;
      const expiryNote = data.expiresAt ? ' · Expires ' + new Date(data.expiresAt).toLocaleString() : '';
      document.getElementById('scan-subheading').textContent =
        'Scan ID: ' + data.id + ' · ' + data.repoUrl + (data.ref ? ' (' + data.ref + ')' : '') + expiryNote;
      renderStages(data.status);
      renderEvents(data.events);
      if (data.status === 'failed') {
        showAlert(document.getElementById('scan-error-box'), data.error || 'Scan failed.', 'error');
        stopStreaming();
      } else if (data.status === 'completed') {
        renderCompletedReport(data);
        stopStreaming();
      }
      return data;
    };

    const initial = await refresh();
    if (!initial || initial.status === 'completed' || initial.status === 'failed') return;

    try {
      const sseUrl =
        '/api/scans/' + encodeURIComponent(scanId) + '/events' +
        (currentScanToken ? '?token=' + encodeURIComponent(currentScanToken) : '');
      eventSource = new EventSource(sseUrl);
      eventSource.onmessage = (evt) => {
        try {
          const payload = JSON.parse(evt.data);
          renderStages(payload.status);
          renderEvents(payload.events);
          if (payload.status === 'completed' || payload.status === 'failed') {
            void refresh();
          }
        } catch {}
      };
      eventSource.onerror = () => {
        if (!pollTimer) pollTimer = setInterval(() => { void refresh(); }, 3000);
      };
    } catch {
      pollTimer = setInterval(() => { void refresh(); }, 3000);
    }
  }

  document.getElementById('scan-form').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const btn = document.getElementById('submit-scan-btn');
    const alertBox = document.getElementById('scan-alert');
    alertBox.classList.add('hidden');
    btn.disabled = true;
    btn.textContent = 'Verifying repository…';
    try {
      const repoUrl = document.getElementById('repoUrl').value.trim();
      const email = document.getElementById('email').value.trim();
      const ref = document.getElementById('ref').value.trim();
      const payload = {
        repoUrl,
        email,
        ...(ref ? { ref } : {}),
        ...(turnstileToken ? { turnstileToken } : {}),
      };
      const res = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (window.turnstile && turnstileWidgetId !== null) {
        window.turnstile.reset(turnstileWidgetId);
        turnstileToken = null;
      }
      if (!res.ok) {
        showAlert(alertBox, data.error || 'Could not start scan.', 'error');
        if (data.code === 'trial_used' || data.code === 'daily_cap_reached') {
          document.getElementById('wl-email').value = email;
          document.getElementById('waitlist-section').scrollIntoView({ behavior: 'smooth' });
        }
        return;
      }
      const hash = data.accessToken ? '#' + encodeURIComponent(data.accessToken) : '';
      window.history.pushState({}, '', '/scan/' + encodeURIComponent(data.id) + hash);
      await openScanView(data.id, data.accessToken || null);
      void loadConfig();
    } catch (err) {
      showAlert(alertBox, 'Network error starting scan: ' + (err.message || err), 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Run Free Security Audit';
    }
  });

  document.getElementById('waitlist-form').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const btn = document.getElementById('waitlist-btn');
    const alertBox = document.getElementById('waitlist-alert');
    btn.disabled = true;
    try {
      const res = await fetch('/api/waitlist', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: document.getElementById('wl-email').value.trim(),
          githubOrg: document.getElementById('wl-org').value.trim() || undefined,
          note: document.getElementById('wl-note').value.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showAlert(alertBox, data.error || 'Could not join waitlist.', 'error');
      } else {
        showAlert(
          alertBox,
          'Thanks! You are on the Early Access waitlist — we will reach out as soon as BYOK & PR-Gate seats open.',
          'success',
        );
      }
    } catch (err) {
      showAlert(alertBox, 'Network error: ' + (err.message || err), 'error');
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('demo-btn').addEventListener('click', () => {
    void openScanView('demo', null);
  });

  document.getElementById('copy-link-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      document.getElementById('copy-link-btn').textContent = 'Copied!';
      setTimeout(() => { document.getElementById('copy-link-btn').textContent = 'Copy Private Report Link'; }, 1500);
    } catch {}
  });

  void loadConfig();
  const match = window.location.pathname.match(/^\/scan\/([A-Za-z0-9-]+)$/);
  if (match && match[1]) {
    void openScanView(match[1], null);
  }
})();
