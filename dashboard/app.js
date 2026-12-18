// Qubix Ledger Dashboard. Plain JS, no build step. All server data is inserted with textContent.
'use strict';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) { if (k === 'class') e.className = v; else e.setAttribute(k, v); }
  for (const k of kids) e.append(k instanceof Node ? k : document.createTextNode(String(k ?? '')));
  return e;
};
const GRADE_COLOR = { A: 'var(--A)', B: 'var(--B)', C: 'var(--C)', D: 'var(--D)', F: 'var(--F)', R: 'var(--R)', '?': 'var(--Q)' };
const DEMO = [
  ['At risk', '0x1111111111111111111111111111111111111111'],
  ['Registered', '0x2222222222222222222222222222222222222222'],
  ['Migrated', '0x3333333333333333333333333333333333333333'],
  ['Smart account', '0x4444444444444444444444444444444444444444'],
  ['Hidden key', '0x5555555555555555555555555555555555555555'],
  ['Forged proof', '0x6666666666666666666666666666666666666666'],
  ['EIP-7702', '0x7777777777777777777777777777777777777777'],
];

async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
  return body;
}

function fmtUnits(wei, dp = 4) {
  const v = BigInt(wei); const base = 10n ** 18n;
  const frac = (v % base).toString().padStart(18, '0').slice(0, dp).replace(/0+$/, '');
  return (v / base).toString() + (frac ? '.' + frac : '');
}

function renderDemo() {
  const box = $('demo'); box.replaceChildren();
  const isDev = $('set').value === 'devnet';
  box.hidden = !isDev;
  if (!isDev) return;
  box.append(el('span', { class: 'muted small' }, 'Demo accounts:'));
  for (const [label, addr] of DEMO) {
    const b = el('button', { type: 'button', class: 'chip' }, label);
    b.addEventListener('click', () => { $('address').value = addr; $('scan-form').requestSubmit(); });
    box.append(b);
  }
}

function render(data) {
  const r = data.readiness;
  $('result').hidden = false;
  const g = $('grade'); g.textContent = r.grade; g.style.background = GRADE_COLOR[r.grade] || 'var(--Q)';
  $('label').textContent = r.label + (r.score !== null ? ` · ${r.score}/100` : '');
  $('summary').textContent = r.summary;
  $('meta').textContent = `${r.address} · ${data.set} · ${r.networksScanned} network(s) scanned · ${new Date(data.scannedAt).toLocaleString()}`;

  $('findings').replaceChildren(...r.findings.map(f => el('li', {}, el('span', { class: `sev ${f.severity}` }, f.severity), el('span', {}, f.text))));
  $('actions').replaceChildren(...(r.actions.length ? r.actions : ['No action needed.']).map(a => el('li', {}, a)));

  const rows = data.networks.map(n => {
    if (!n.ok) return el('tr', {}, el('td', {}, n.name), el('td', { class: 'na', colspan: '6' }, 'unreachable: ' + n.error));
    const reg = n.registry;
    const regText = !reg ? 'not configured' : !reg.deployed ? 'not deployed' : reg.record.status === 'None' ? '—' : `${reg.record.status} · ${reg.algorithmName || 'alg ' + reg.record.algorithm}`;
    const proof = reg && reg.proof ? (reg.proof.valid ? el('span', { class: 'no' }, 'valid') : el('span', { class: 'yes' }, 'INVALID')) : el('span', { class: 'na' }, reg && reg.proofError ? 'n/a' : '—');
    const vis = n.revealsKey === null ? el('span', { class: 'na' }, 'n/a') : n.revealsKey ? el('span', { class: 'yes' }, 'yes') : el('span', { class: 'no' }, 'no');
    const type = { eoa: 'EOA', eip7702: 'EOA + 7702', contract: 'Contract' }[n.accountType];
    return el('tr', {}, el('td', {}, n.name), el('td', {}, type), el('td', {}, n.nonce), el('td', {}, `${fmtUnits(n.balanceWei)} ${n.symbol}`), el('td', {}, vis), el('td', {}, regText), el('td', {}, proof));
  });
  $('nets').tBodies[0].replaceChildren(...rows);
  $('result').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function init() {
  try {
    const nets = await api('/api/networks');
    const sel = $('set');
    for (const s of nets.sets) sel.append(el('option', { value: s }, s));
    sel.value = nets.set;
    sel.addEventListener('change', renderDemo);
    renderDemo();
  } catch (e) { $('scan-status').textContent = 'API unavailable: ' + e.message; $('scan-status').className = 'status err'; }

  try {
    const algs = await api('/api/algorithms');
    $('algs').tBodies[0].replaceChildren(...algs.map(a => el('tr', {}, el('td', {}, a.id), el('td', {}, a.name), el('td', {}, a.standard), el('td', {}, `${a.publicKeyBytes} B`), el('td', {}, `${a.maxSignatureBytes} B${a.name.startsWith('FN') ? ' max' : ''}`), el('td', {}, a.verifiable ? 'yes' : (a.note || 'not yet')))));
  } catch { /* non-fatal */ }

  $('scan-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const addr = $('address').value.trim();
    const st = $('scan-status'); const btn = $('scan-btn');
    if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) { st.textContent = 'Enter a 0x address with 40 hex characters.'; st.className = 'status err'; return; }
    st.textContent = 'Scanning 8 networks…'; st.className = 'status'; btn.disabled = true;
    try {
      render(await api(`/api/readiness/${addr}?set=${encodeURIComponent($('set').value)}`));
      st.textContent = '';
    } catch (e) { st.textContent = e.message; st.className = 'status err'; }
    finally { btn.disabled = false; }
  });

  $('verify-btn').addEventListener('click', async () => {
    const out = $('verify-out');
    let body;
    try { body = JSON.parse($('binding').value); } catch { out.textContent = 'Not valid JSON.'; out.className = 'status err'; return; }
    try {
      const r = await api('/api/bindings/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      out.textContent = r.valid ? `Valid ${r.algorithm} binding · keyHash ${r.keyHash.slice(0, 18)}…` : `Invalid: ${r.reason}`;
      out.className = r.valid ? 'status ok' : 'status err';
    } catch (e) { out.textContent = e.message; out.className = 'status err'; }
  });
}

init();
