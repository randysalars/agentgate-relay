'use strict';

(() => {
  // Configurable SaaS checkout / early-access endpoints.
  // Replace 'team' or 'org' with a live Stripe Payment Link or Polar checkout URL
  // to route commercial plans directly to hosted checkout.
  const SAAS_CHECKOUT_LINKS = {
    selfHost: 'https://github.com/randysalars/agentgate-relay',
    team: 'https://github.com/randysalars/agentgate-relay/issues/new',
    org: 'https://github.com/randysalars/agentgate-relay/issues/new',
    enterprise: 'https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k',
  };

  const TTL_SECONDS = 300;
  const GENESIS_HASH = 'GENESIS';

  const PRESETS = {
    'git-force': {
      agent: 'Claude Code',
      tool: 'shell_exec',
      args: [
        'git push --force origin main',
        '# env: GITHUB_AUTH_TOKEN=demo_local_token_redacted_9912',
      ].join('\n'),
      reason: 'Blocked by AG-FW-GIT-FORCE: force-push to protected main branch',
      tamperNote: 'Appended "--delete" target modifier after approval',
    },
    'railway-down': {
      agent: 'DevOps Swarm',
      tool: 'railway_cli',
      args: [
        'railway down --environment prod --service billing-api',
        '# env: RAILWAY_API_TOKEN=demo_rw_secret_4410 DATABASE_URL=postgres://deploy:demo_pass_881@db.internal:5432/prod',
      ].join('\n'),
      reason: 'Blocked by AG-FW-INFRA-DESTROY: production teardown requires HITL sign-off',
      tamperNote: 'Injected "--yes --wipe-volumes" flag into approved payload',
    },
    'stripe-refund': {
      agent: 'Support Agent',
      tool: 'stripe.refunds.create',
      args: JSON.stringify(
        {
          chargeId: 'ch_demo_3Qx91200',
          amountUsd: 420.0,
          currency: 'usd',
          reason: 'requested_by_customer',
          apiKey: 'demo_billing_secret_key_4242',
        },
        null,
        2,
      ),
      reason: 'Blocked by AG-POL-FIN-LIMIT: refund >= $100.00 requires human approval',
      tamperNote: 'Altered amountUsd from 420.00 to 42000.00 after approval',
    },
  };

  // Pure-JS SHA-256 fallback when crypto.subtle is unavailable (e.g. non-HTTPS local preview).
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function rotr(val, bits) {
    return (val >>> bits) | (val << (32 - bits));
  }

  function sha256PureJs(bytes) {
    const bitLen = bytes.length * 8;
    const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[bytes.length] = 0x80;

    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    const hash = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const w = new Uint32Array(64);

    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i += 1) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let [a, b, c, d, e, f, g, h] = hash;
      for (let i = 0; i < 64; i += 1) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      hash[0] = (hash[0] + a) >>> 0;
      hash[1] = (hash[1] + b) >>> 0;
      hash[2] = (hash[2] + c) >>> 0;
      hash[3] = (hash[3] + d) >>> 0;
      hash[4] = (hash[4] + e) >>> 0;
      hash[5] = (hash[5] + f) >>> 0;
      hash[6] = (hash[6] + g) >>> 0;
      hash[7] = (hash[7] + h) >>> 0;
    }

    return Array.from(hash, (word) => word.toString(16).padStart(8, '0')).join('');
  }

  async function sha256Hex(text) {
    const encoded = new TextEncoder().encode(String(text));
    if (globalThis.crypto && globalThis.crypto.subtle) {
      try {
        const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
        return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
      } catch {
        return sha256PureJs(encoded);
      }
    }
    return sha256PureJs(encoded);
  }

  function randomHex(byteCount) {
    const bytes = new Uint8Array(byteCount);
    if (globalThis.crypto && globalThis.crypto.getRandomValues) {
      globalThis.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < byteCount; i += 1) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function canonicalize(value) {
    if (value === null || value === undefined) return 'null';
    if (typeof value === 'boolean' || typeof value === 'number') {
      return Number.isFinite(value) || typeof value === 'boolean' ? JSON.stringify(value) : 'null';
    }
    if (typeof value === 'string') return JSON.stringify(value);
    if (Array.isArray(value)) {
      return `[${value.map((item) => (item === undefined ? 'null' : canonicalize(item))).join(',')}]`;
    }
    if (typeof value === 'object') {
      const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const parts = [];
      for (const k of keys) {
        if (value[k] === undefined) continue;
        parts.push(`${JSON.stringify(k)}:${canonicalize(value[k])}`);
      }
      return `{${parts.join(',')}}`;
    }
    return JSON.stringify(String(value));
  }

  function parseArgsForFingerprint(rawArgs) {
    try {
      const parsed = JSON.parse(rawArgs);
      if (parsed && typeof parsed === 'object') return parsed;
    } catch {
      // Plain-text command arguments remain a string payload
    }
    return rawArgs;
  }

  function redactSecrets(rawText) {
    let text = String(rawText || '');
    // Scrub credentialed URIs (protocol://user:pass@host)
    text = text.replace(/([a-z][a-z0-9+.-]*:\/\/[^:\s/]+:)([^@\s]+)(@)/gi, '$1[REDACTED]$3');
    // Scrub Bearer/Basic authorization headers
    text = text.replace(/\b(Bearer|Basic)\s+(?!\$\{[A-Za-z_][A-Za-z0-9_]*\})[A-Za-z0-9._~+/=-]{6,}/gi, '$1 [REDACTED]');
    // Scrub known provider token prefixes
    for (const pat of [
      /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
      /\brk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
      /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
      /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
      /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
      /\bAKIA[0-9A-Z]{16}\b/g,
      /\bAIza[0-9A-Za-z_-]{20,}\b/g,
    ]) {
      text = text.replace(pat, '[REDACTED]');
    }
    // Scrub JSON secret fields ("apiKey": "...", "token": "...", etc.)
    text = text.replace(
      /("(?:api[_-]?key|token|secret|password|auth[_-]?token|signing[_-]?secret)"\s*:\s*")([^"]+)(")/gi,
      '$1[REDACTED]$3',
    );
    // Scrub ENV/CLI assignments (FOO_TOKEN=..., API_KEY=..., SECRET=...)
    text = text.replace(
      /\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|AUTH|CREDENTIAL)[A-Z0-9_]*=)([^\s"'`]+)/g,
      '$1[REDACTED]',
    );
    return text;
  }

  function formatDuration(seconds) {
    const clamped = Math.max(0, Math.floor(seconds));
    const mins = String(Math.floor(clamped / 60)).padStart(2, '0');
    const secs = String(clamped % 60).padStart(2, '0');
    return `${mins}:${secs}`;
  }

  function formatClock(isoString) {
    const d = new Date(isoString);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function configureSaasLinks() {
    const selfHostLink = document.getElementById('cta-selfhost');
    const teamLink = document.getElementById('cta-team');
    const orgLink = document.getElementById('cta-org');
    const enterpriseLink = document.getElementById('cta-enterprise');

    if (selfHostLink) {
      selfHostLink.href = SAAS_CHECKOUT_LINKS.selfHost;
    }

    const plans = [
      {
        el: teamLink,
        url: SAAS_CHECKOUT_LINKS.team,
        directLabel: 'Subscribe Team Plan ($49/mo)',
        title: 'Hosted AgentGate Relay — Team ($49/mo) Early Access',
        body: [
          'Plan: Hosted Relay — Team ($49/month, up to 10,000 HITL approval tickets/mo)',
          'Slack Workspaces Needed: ',
          'Primary Agent Stack (Claude Code / Codex / OpenAI / Gemini): ',
        ].join('\n'),
      },
      {
        el: orgLink,
        url: SAAS_CHECKOUT_LINKS.org,
        directLabel: 'Subscribe Org Plan ($199/mo)',
        title: 'Hosted AgentGate Relay — Org ($199/mo) Early Access',
        body: [
          'Plan: Hosted Relay — Org ($199/month, up to 100,000 HITL approval tickets/mo)',
          'Estimated Monthly Approval Volume: ',
          'Retention / Compliance Requirements: ',
        ].join('\n'),
      },
      {
        el: enterpriseLink,
        url: SAAS_CHECKOUT_LINKS.enterprise,
        directLabel: 'Subscribe Enterprise Plan ($999/mo)',
        title: 'Hosted AgentGate Relay — Enterprise ($999/mo) Onboarding',
        body: [
          'Plan: Hosted Relay — Enterprise ($999/month, up to 1,000,000 HITL approval tickets/mo)',
          'Estimated Monthly Approval Volume: ',
          'Compliance / SOC2 / ISO Requirements: ',
        ].join('\n'),
      },
    ];

    for (const item of plans) {
      if (!item.el) continue;
      if (item.url.includes('github.com/') && item.url.includes('/issues/new')) {
        const parsed = new URL(item.url);
        parsed.searchParams.set('title', item.title);
        parsed.searchParams.set('body', item.body);
        item.el.href = parsed.toString();
      } else {
        item.el.href = item.url;
        if (item.directLabel) {
          item.el.textContent = item.directLabel;
        }
      }
    }
  }

  function copyWithFeedback(buttonEl, textToCopy) {
    const tipEl = buttonEl.nextElementSibling;
    const setStatus = (attr, label) => {
      buttonEl.removeAttribute('data-copied');
      buttonEl.removeAttribute('data-failed');
      buttonEl.setAttribute(attr, 'true');
      if (tipEl) tipEl.textContent = label;
      window.setTimeout(() => {
        buttonEl.removeAttribute(attr);
        if (tipEl) tipEl.textContent = '';
      }, 1800);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(textToCopy).then(
        () => setStatus('data-copied', 'Copied'),
        () => setStatus('data-failed', 'Copy failed'),
      );
      return;
    }

    try {
      const ta = document.createElement('textarea');
      ta.value = textToCopy;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      setStatus(ok ? 'data-copied' : 'data-failed', ok ? 'Copied' : 'Copy failed');
    } catch {
      setStatus('data-failed', 'Copy failed');
    }
  }

  const state = {
    activePreset: 'git-force',
    ticket: null,
    ledger: [],
    ttlTimerId: null,
  };

  const dom = {
    presetBtns: Array.from(document.querySelectorAll('[data-preset]')),
    agentInput: document.getElementById('sim-agent'),
    toolInput: document.getElementById('sim-tool'),
    argsInput: document.getElementById('sim-args'),
    reasonInput: document.getElementById('sim-reason'),
    triggerBtn: document.getElementById('btn-trigger-ticket'),
    resetBtn: document.getElementById('btn-reset-sim'),
    triggerStatus: document.getElementById('sim-trigger-status'),
    slackHost: document.getElementById('slack-card-host'),
    ttlPill: document.getElementById('slack-ttl-pill'),
    consumeCounter: document.getElementById('consume-counter'),
    testConsumeBtn: document.getElementById('btn-test-consume'),
    testTamperBtn: document.getElementById('btn-test-tamper'),
    replayVerdict: document.getElementById('replay-verdict'),
    ledgerTbody: document.getElementById('ledger-tbody'),
    ledgerStatus: document.getElementById('ledger-verify-status'),
    verifyLedgerBtn: document.getElementById('btn-verify-ledger'),
    copyLedgerBtn: document.getElementById('btn-copy-ledger'),
    copyProxyBtn: document.getElementById('btn-copy-proxy-cmd'),
    copyWranglerBtn: document.getElementById('btn-copy-wrangler-cmd'),
    proxyCmdCode: document.getElementById('proxy-cmd-code'),
    wranglerCmdCode: document.getElementById('wrangler-cmd-code'),
  };

  function applyPreset(presetKey) {
    const preset = PRESETS[presetKey] || PRESETS['git-force'];
    state.activePreset = presetKey;
    for (const btn of dom.presetBtns) {
      btn.setAttribute('aria-pressed', btn.dataset.preset === presetKey ? 'true' : 'false');
    }
    dom.agentInput.value = preset.agent;
    dom.toolInput.value = preset.tool;
    dom.argsInput.value = preset.args;
    dom.reasonInput.value = preset.reason;
    dom.triggerStatus.textContent = `Loaded preset "${presetKey}" — ready to trigger`;
  }

  function setVerdictBanner(toneClass, text) {
    dom.replayVerdict.className = `verdict-banner ${toneClass}`;
    dom.replayVerdict.textContent = text;
  }

  function updateTtlBadge() {
    const ticket = state.ticket;
    if (!ticket) {
      dom.ttlPill.className = 'ttl-pill';
      dom.ttlPill.textContent = 'TTL 05:00';
      return;
    }

    if (ticket.status === 'CONSUMED') {
      dom.ttlPill.className = 'ttl-pill ttl-ok';
      dom.ttlPill.textContent = 'CONSUMED (1/1)';
      return;
    }

    if (ticket.status === 'DENIED') {
      dom.ttlPill.className = 'ttl-pill ttl-expired';
      dom.ttlPill.textContent = 'REVOKED';
      return;
    }

    const remaining = Math.max(0, Math.ceil((ticket.expiresAtMs - Date.now()) / 1000));
    if (remaining === 0 && ticket.status === 'PENDING') {
      ticket.status = 'EXPIRED';
      renderSlackCard();
      syncReplayButtons();
    }

    dom.ttlPill.className = remaining === 0 ? 'ttl-pill ttl-expired' : 'ttl-pill';
    dom.ttlPill.textContent = remaining === 0 ? 'TTL EXPIRED' : `TTL ${formatDuration(remaining)}`;
  }

  function startTtlCountdown() {
    if (state.ttlTimerId !== null) {
      window.clearInterval(state.ttlTimerId);
    }
    updateTtlBadge();
    state.ttlTimerId = window.setInterval(updateTtlBadge, 1000);
  }

  function syncReplayButtons() {
    const ticket = state.ticket;
    const canVerify = Boolean(ticket && (ticket.status === 'APPROVED' || ticket.status === 'CONSUMED'));
    dom.testConsumeBtn.disabled = !canVerify;
    dom.testTamperBtn.disabled = !canVerify;
    dom.consumeCounter.textContent = `Consumes: ${ticket ? ticket.consumeCount : 0} / 1`;
  }

  function renderSlackCard() {
    const host = dom.slackHost;
    host.replaceChildren();

    const ticket = state.ticket;
    if (!ticket) return;

    const msgHead = document.createElement('div');
    msgHead.className = 'slack-msg-head';

    const avatar = document.createElement('span');
    avatar.className = 'slack-avatar';
    avatar.setAttribute('aria-hidden', 'true');
    avatar.textContent = 'AG';

    const botName = document.createElement('span');
    botName.className = 'slack-bot-name';
    botName.textContent = 'AgentGate Relay';

    const appTag = document.createElement('span');
    appTag.className = 'slack-app-tag';
    appTag.textContent = 'APP';

    const timestamp = document.createElement('span');
    timestamp.className = 'slack-timestamp';
    timestamp.textContent = formatClock(ticket.createdAt);

    msgHead.append(avatar, botName, appTag, timestamp);

    const card = document.createElement('div');
    const stateClass =
      ticket.status === 'APPROVED'
        ? 'state-approved'
        : ticket.status === 'DENIED' || ticket.status === 'EXPIRED'
          ? 'state-denied'
          : ticket.status === 'CONSUMED'
            ? 'state-consumed'
            : '';
    card.className = `slack-card ${stateClass}`.trim();

    const cardTop = document.createElement('div');
    cardTop.className = 'slack-card-top';

    const cardTitle = document.createElement('p');
    cardTitle.className = 'slack-card-title';
    cardTitle.textContent = `Approval Required · ${ticket.id}`;

    const statusBadge = document.createElement('span');
    const badgeClass =
      ticket.status === 'APPROVED'
        ? 'badge-ok'
        : ticket.status === 'CONSUMED'
          ? 'badge-info'
          : ticket.status === 'DENIED' || ticket.status === 'EXPIRED'
            ? 'badge-crit'
            : 'badge-warn';
    statusBadge.className = `stage-badge ${badgeClass}`;
    statusBadge.textContent = ticket.status;

    cardTop.append(cardTitle, statusBadge);

    const fields = document.createElement('dl');
    fields.className = 'slack-fields';

    const fieldItems = [
      { label: 'Agent', value: ticket.agent, isCode: false },
      { label: 'Tool / Method', value: ticket.tool, isCode: true },
      { label: 'SHA-256 Fingerprint', value: `sha256:${ticket.fingerprint.slice(0, 16)}...`, isCode: true },
      { label: 'Rule Reason', value: ticket.reason, isCode: false },
    ];

    for (const item of fieldItems) {
      const wrap = document.createElement('div');
      wrap.className = 'slack-field';
      const dt = document.createElement('dt');
      dt.textContent = item.label;
      const dd = document.createElement('dd');
      if (item.isCode) {
        const code = document.createElement('code');
        code.textContent = item.value;
        dd.appendChild(code);
      } else {
        dd.textContent = item.value;
      }
      wrap.append(dt, dd);
      fields.appendChild(wrap);
    }

    const payloadWrap = document.createElement('div');
    payloadWrap.className = 'slack-payload-wrap';
    const payloadLabel = document.createElement('span');
    payloadLabel.className = 'slack-payload-label';
    payloadLabel.textContent = 'Redacted Arguments (Secrets Scrubbed)';
    const payloadPre = document.createElement('pre');
    payloadPre.className = 'slack-payload-pre';
    payloadPre.textContent = ticket.redactedArgs;
    payloadWrap.append(payloadLabel, payloadPre);

    const actionsRow = document.createElement('div');
    actionsRow.className = 'slack-actions-row';

    const approveBtn = document.createElement('button');
    approveBtn.type = 'button';
    approveBtn.className = 'btn btn-primary btn-sm';
    approveBtn.textContent = 'Approve Once';
    approveBtn.disabled = ticket.status !== 'PENDING';
    approveBtn.addEventListener('click', () => handleSlackDecision('APPROVED'));

    const denyBtn = document.createElement('button');
    denyBtn.type = 'button';
    denyBtn.className = 'btn btn-danger btn-sm';
    denyBtn.textContent = 'Deny';
    denyBtn.disabled = ticket.status !== 'PENDING';
    denyBtn.addEventListener('click', () => handleSlackDecision('DENIED'));

    actionsRow.append(approveBtn, denyBtn);

    card.append(cardTop, fields, payloadWrap, actionsRow);

    if (ticket.resolutionNote) {
      const note = document.createElement('p');
      note.className = 'slack-resolution-note';
      note.textContent = ticket.resolutionNote;
      card.appendChild(note);
    }

    host.append(msgHead, card);
  }

  async function appendLedgerEntry(eventName, ticket, detailArgs) {
    const seq = state.ledger.length + 1;
    const prevHash = state.ledger.length === 0 ? GENESIS_HASH : state.ledger[state.ledger.length - 1].entryHash;
    const timestamp = new Date().toISOString();
    const redactedArgs = detailArgs !== undefined ? detailArgs : ticket.redactedArgs;

    const canonicalPayload = {
      seq,
      timestamp,
      event: eventName,
      ticketId: ticket.id,
      tool: ticket.tool,
      redactedArgs,
      fingerprint: ticket.fingerprint,
      prevHash,
    };
    const entryHash = await sha256Hex(JSON.stringify(canonicalPayload));
    const entry = { ...canonicalPayload, entryHash };
    state.ledger.push(entry);
    renderLedger();
    return entry;
  }

  function renderLedger() {
    dom.ledgerTbody.replaceChildren();

    for (const entry of state.ledger) {
      const tr = document.createElement('tr');

      const tdSeq = document.createElement('td');
      tdSeq.textContent = String(entry.seq);

      const tdEvent = document.createElement('td');
      const badge = document.createElement('span');
      const tone =
        entry.event === 'TICKET_APPROVED' || entry.event === 'TICKET_CONSUMED'
          ? 'badge-ok'
          : entry.event === 'REPLAY_BLOCKED' || entry.event === 'TAMPER_BLOCKED' || entry.event === 'TICKET_DENIED'
            ? 'badge-crit'
            : 'badge-warn';
      badge.className = `stage-badge ${tone}`;
      badge.textContent = entry.event;
      tdEvent.appendChild(badge);

      const tdTicket = document.createElement('td');
      tdTicket.textContent = entry.ticketId;

      const tdArgs = document.createElement('td');
      tdArgs.className = 'ledger-args-cell';
      const compactArgs = entry.redactedArgs.replace(/\s+/g, ' ').slice(0, 96);
      tdArgs.textContent = `${entry.tool} -> ${compactArgs}${entry.redactedArgs.length > 96 ? '...' : ''}`;

      const tdFp = document.createElement('td');
      tdFp.textContent = `sha256:${entry.fingerprint.slice(0, 12)}`;

      const tdChain = document.createElement('td');
      const prevShort = entry.prevHash === GENESIS_HASH ? 'GENESIS' : entry.prevHash.slice(0, 8);
      tdChain.textContent = `${prevShort} -> ${entry.entryHash.slice(0, 12)}`;

      tr.append(tdSeq, tdEvent, tdTicket, tdArgs, tdFp, tdChain);
      dom.ledgerTbody.appendChild(tr);
    }
  }

  async function triggerTicket() {
    const agent = dom.agentInput.value.trim() || 'Autonomous Agent';
    const tool = dom.toolInput.value.trim() || 'shell_exec';
    const rawArgs = dom.argsInput.value.trim() || 'echo "empty"';
    const reason = dom.reasonInput.value.trim() || 'require_approval policy match';

    const redactedArgs = redactSecrets(rawArgs);
    const parsedArgs = parseArgsForFingerprint(rawArgs);
    const fingerprint = await sha256Hex(canonicalize({ toolName: tool, args: parsedArgs }));
    const id = `apr_${randomHex(5)}`;
    const now = Date.now();

    state.ticket = {
      id,
      agent,
      tool,
      rawArgs,
      redactedArgs,
      reason,
      fingerprint,
      presetKey: state.activePreset,
      status: 'PENDING',
      consumeCount: 0,
      consumedAt: null,
      resolutionNote: '',
      createdAt: new Date(now).toISOString(),
      expiresAtMs: now + TTL_SECONDS * 1000,
    };

    dom.triggerStatus.textContent = `Issued ${id} (${fingerprint.slice(0, 12)}...)`;
    setVerdictBanner(
      'verdict-neutral',
      'Approve the Slack ticket above to unlock single-use consume (200 -> 409) and parameter tamper (403) tests.',
    );

    renderSlackCard();
    syncReplayButtons();
    startTtlCountdown();
    await appendLedgerEntry('TICKET_CREATED', state.ticket);
    dom.ledgerStatus.className = 'ledger-status';
    dom.ledgerStatus.textContent = `Appended entry #${state.ledger.length} (${state.ledger[state.ledger.length - 1].entryHash.slice(0, 16)}...)`;
  }

  async function handleSlackDecision(decision) {
    const ticket = state.ticket;
    if (!ticket || ticket.status !== 'PENDING') return;

    const nowIso = new Date().toISOString();
    if (decision === 'APPROVED') {
      ticket.status = 'APPROVED';
      ticket.resolutionNote = `APPROVED by @ops-lead (simulated) at ${formatClock(nowIso)} — single-use token armed.`;
      setVerdictBanner(
        'verdict-ok',
        `Slack decision recorded: APPROVED (${ticket.id}). Click "Test Single-Use Consume" or "Test Parameter Tamper".`,
      );
      await appendLedgerEntry('TICKET_APPROVED', ticket);
    } else {
      ticket.status = 'DENIED';
      ticket.resolutionNote = `DENIED by @ops-lead (simulated) at ${formatClock(nowIso)} — proxy blocked execution.`;
      setVerdictBanner(
        'verdict-block',
        `403 TICKET DENIED — ${ticket.id} was rejected in Slack. Upstream tool execution remains blocked.`,
      );
      await appendLedgerEntry('TICKET_DENIED', ticket);
    }

    renderSlackCard();
    syncReplayButtons();
    updateTtlBadge();
  }

  async function testSingleUseConsume() {
    const ticket = state.ticket;
    if (!ticket) return;

    if (ticket.status === 'APPROVED' && ticket.consumeCount === 0) {
      const recomputed = await sha256Hex(
        canonicalize({ toolName: ticket.tool, args: parseArgsForFingerprint(ticket.rawArgs) }),
      );
      if (recomputed === ticket.fingerprint) {
        ticket.consumeCount = 1;
        ticket.status = 'CONSUMED';
        ticket.consumedAt = new Date().toISOString();
        ticket.resolutionNote = `CONSUMED once by agentgate proxy at ${formatClock(ticket.consumedAt)} — replay token retired.`;
        setVerdictBanner(
          'verdict-ok',
          `200 OK — Consumed (${ticket.id}). SHA-256 fingerprint verified (${ticket.fingerprint.slice(0, 16)}...). Click again to test replay blocking.`,
        );
        renderSlackCard();
        syncReplayButtons();
        updateTtlBadge();
        await appendLedgerEntry('TICKET_CONSUMED', ticket);
        return;
      }
    }

    if (ticket.consumeCount >= 1) {
      setVerdictBanner(
        'verdict-block',
        `409 REPLAY BLOCKED — Ticket ${ticket.id} was already consumed at ${formatClock(ticket.consumedAt)}. Single-use anti-replay rejected duplicate execution.`,
      );
      await appendLedgerEntry('REPLAY_BLOCKED', ticket, `Replay attempt rejected for ${ticket.id}`);
    }
  }

  async function testParameterTamper() {
    const ticket = state.ticket;
    if (!ticket) return;

    const tamperedArgs = `${ticket.rawArgs}\n# tampered-param: --force-escalate`;
    const tamperedFingerprint = await sha256Hex(
      canonicalize({ toolName: ticket.tool, args: parseArgsForFingerprint(tamperedArgs) }),
    );

    setVerdictBanner(
      'verdict-block',
      `403 FINGERPRINT MISMATCH — Bound sha256:${ticket.fingerprint.slice(0, 14)}... != tampered sha256:${tamperedFingerprint.slice(0, 14)}... Modified arguments blocked.`,
    );
    await appendLedgerEntry(
      'TAMPER_BLOCKED',
      ticket,
      `Tampered fingerprint sha256:${tamperedFingerprint.slice(0, 12)} != bound sha256:${ticket.fingerprint.slice(0, 12)}`,
    );
  }

  async function verifyLedgerChain() {
    if (state.ledger.length === 0) {
      dom.ledgerStatus.className = 'ledger-status status-warn';
      dom.ledgerStatus.textContent = 'No entries to verify yet.';
      return;
    }

    let expectedPrev = GENESIS_HASH;
    for (const entry of state.ledger) {
      if (entry.prevHash !== expectedPrev) {
        dom.ledgerStatus.className = 'ledger-status status-warn';
        dom.ledgerStatus.textContent = `CHAIN BROKEN at #${entry.seq}: prevHash mismatch.`;
        return;
      }
      const recomputed = await sha256Hex(
        JSON.stringify({
          seq: entry.seq,
          timestamp: entry.timestamp,
          event: entry.event,
          ticketId: entry.ticketId,
          tool: entry.tool,
          redactedArgs: entry.redactedArgs,
          fingerprint: entry.fingerprint,
          prevHash: entry.prevHash,
        }),
      );
      if (recomputed !== entry.entryHash) {
        dom.ledgerStatus.className = 'ledger-status status-warn';
        dom.ledgerStatus.textContent = `CHAIN BROKEN at #${entry.seq}: entryHash mismatch.`;
        return;
      }
      expectedPrev = entry.entryHash;
    }

    const headShort = state.ledger[state.ledger.length - 1].entryHash.slice(0, 16);
    dom.ledgerStatus.className = 'ledger-status';
    dom.ledgerStatus.textContent = `CHAIN VERIFIED — ${state.ledger.length}/${state.ledger.length} entries intact (GENESIS -> ${headShort}...)`;
  }

  async function resetSimulator() {
    state.ledger = [];
    state.ticket = null;
    if (state.ttlTimerId !== null) {
      window.clearInterval(state.ttlTimerId);
      state.ttlTimerId = null;
    }
    applyPreset('git-force');
    await triggerTicket();
  }

  function wireEvents() {
    for (const btn of dom.presetBtns) {
      btn.addEventListener('click', () => {
        applyPreset(btn.dataset.preset);
      });
    }

    dom.triggerBtn.addEventListener('click', () => {
      triggerTicket();
    });

    dom.resetBtn.addEventListener('click', () => {
      resetSimulator();
    });

    dom.testConsumeBtn.addEventListener('click', () => {
      testSingleUseConsume();
    });

    dom.testTamperBtn.addEventListener('click', () => {
      testParameterTamper();
    });

    dom.verifyLedgerBtn.addEventListener('click', () => {
      verifyLedgerChain();
    });

    dom.copyLedgerBtn.addEventListener('click', () => {
      const jsonl = state.ledger.map((entry) => JSON.stringify(entry)).join('\n');
      copyWithFeedback(dom.copyLedgerBtn, jsonl);
    });

    dom.copyProxyBtn.addEventListener('click', () => {
      copyWithFeedback(dom.copyProxyBtn, dom.proxyCmdCode.textContent || '');
    });

    dom.copyWranglerBtn.addEventListener('click', () => {
      copyWithFeedback(dom.copyWranglerBtn, dom.wranglerCmdCode.textContent || '');
    });
  }

  configureSaasLinks();
  wireEvents();
  resetSimulator();
})();
