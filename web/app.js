'use strict';

function formatRate(bits) {
  bits = Number.isFinite(bits) && bits > 0 ? bits : 0;
  const divisor = bits >= 1e9 ? 1e9 : bits >= 1e6 ? 1e6 : 1e3;
  const unit = divisor === 1e9 ? 'Gbps' : divisor === 1e6 ? 'Mbps' : 'Kbps';
  return `${Number((bits / divisor).toFixed(2))} ${unit}`;
}

const clientNames = new Intl.Collator('en', {numeric:true, sensitivity:'base'});
function compareClients(a, b) {
  return clientNames.compare(a.name, b.name) || a.id.localeCompare(b.id);
}

function mergeRows(previous, rows, start, sequence, reset) {
  const result = new Map();
  const first = Math.max(0, sequence - 300);
  for (const row of rows) {
    const old = !reset && previous.get(row.id);
    const oldStart = old ? old.end - old.history.length : 0;
    const history = [];
    for (let index = first; index < sequence; index++) {
      const point = index >= start && index - start < row.history.length ? row.history[index - start] :
        old && index >= oldStart && index < old.end ? old.history[index - oldStart] : [0, 0];
      history.push(point);
    }
    result.set(row.id, {...row, history, end:sequence});
  }
  return result;
}

if (typeof module !== 'undefined') module.exports = {formatRate, mergeRows, compareClients};

if (typeof document !== 'undefined') {
  const byId = id => document.getElementById(id);
  const state = {sequence:null, started:null, interfaces:new Map(), clients:new Map()};
  const interfaceRows = new Map(), clientRows = new Map();
  let resetVersion = 0;

  function draw(canvas, row) {
    const width = canvas.clientWidth, height = canvas.clientHeight;
    const pixelRatio = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * pixelRatio); canvas.height = Math.round(height * pixelRatio);
    const ctx = canvas.getContext('2d');
    if (!ctx || !width) return;
    ctx.scale(pixelRatio, pixelRatio);
    const data = row.history;
    const ceiling = Math.max(1, ...data.flat());
    const styles = getComputedStyle(document.documentElement);
    for (const [channel, color] of [[1, styles.getPropertyValue('--green').trim()], [0, styles.getPropertyValue('--blue').trim()]]) {
      if (!data.length) continue;
      const points = data.map((point, index) => [
        (300 - data.length + index) / 299 * width,
        height - 3 - Math.max(0, point[channel]) / ceiling * (height - 7)
      ]);
      if (points.length === 1) points.unshift([points[0][0] - 2, points[0][1]]);
      ctx.beginPath(); ctx.moveTo(points[0][0], height);
      for (const [x,y] of points) ctx.lineTo(x,y);
      ctx.lineTo(width, height); ctx.closePath();
      ctx.globalAlpha = .07; ctx.fillStyle = color; ctx.fill(); ctx.globalAlpha = 1;
      ctx.beginPath(); points.forEach(([x,y], index) => index ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
      ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.lineJoin = 'round'; ctx.lineCap = 'round'; ctx.stroke();
    }
    canvas.setAttribute('aria-label', `Upload and download over the last 5 minutes; peak upload ${formatRate(row.peak_up)}, peak download ${formatRate(row.peak_down)}`);
  }

  function textNode(tag, className) {
    const node = document.createElement(tag); if (className) node.className = className; return node;
  }

  function makeRow(isClient) {
    const tr = document.createElement('tr');
    const nameCell = document.createElement('td');
    tr.name = textNode('span', 'name-main'); tr.detail = textNode('span', 'name-detail');
    nameCell.append(tr.name, tr.detail); tr.append(nameCell);
    if (isClient) { tr.interfaces = document.createElement('td'); tr.append(tr.interfaces); }
    tr.up = textNode('td', 'rate upload'); tr.down = textNode('td', 'rate download');
    const trend = document.createElement('td'); trend.className = 'trend-column';
    tr.canvas = document.createElement('canvas'); tr.canvas.setAttribute('role', 'img'); trend.append(tr.canvas);
    tr.peakUp = textNode('td', 'peak'); tr.peakDown = textNode('td', 'peak');
    tr.append(tr.up, tr.down, trend, tr.peakUp, tr.peakDown);
    return tr;
  }

  function renderTable(body, cache, rows, isClient) {
    const ids = new Set(rows.map(row => row.id));
    for (const [id, tr] of cache) if (!ids.has(id)) { tr.remove(); cache.delete(id); }
    const empty = body.querySelector('.empty');
    if (!rows.length) {
      if (empty) return;
      const tr = textNode('tr', 'empty'); const td = document.createElement('td');
      td.colSpan = isClient ? 7 : 6;
      td.textContent = isClient ? 'No clients detected.' : 'No interface data.';
      tr.append(td); body.append(tr); return;
    }
    empty?.remove();
    for (const [index, row] of rows.entries()) {
      let tr = cache.get(row.id);
      if (!tr) { tr = makeRow(isClient); cache.set(row.id, tr); }
      tr.name.textContent = row.name; tr.name.title = row.name;
      tr.detail.textContent = isClient ? (row.addresses[0] === row.name ? row.mac || 'IP client' : row.addresses[0]) :
        row.status === 'missing' ? 'Waiting for interface' : row.status === 'down' ? 'Down' : row.error ? 'Capture limited' : 'Up';
      tr.detail.title = isClient ? row.addresses.join('\n') : row.error || 'Upload = TX; download = RX';
      if (isClient) {
        tr.interfaces.title = row.interfaces.join(', ');
        tr.interfaces.replaceChildren(...row.interfaces.map(name => {
          const pill = textNode('span', 'interface-pill'); pill.textContent = name; return pill;
        }));
      }
      tr.up.textContent = formatRate(row.up); tr.down.textContent = formatRate(row.down);
      tr.peakUp.textContent = formatRate(row.peak_up); tr.peakDown.textContent = formatRate(row.peak_down);
      tr.series = row;
      if (body.children[index] !== tr) body.insertBefore(tr, body.children[index] || null);
      draw(tr.canvas, row);
    }
  }

  function render(data) {
    state.interfaces = mergeRows(state.interfaces, data.interfaces, data.history_start, data.sequence, data.reset);
    state.clients = mergeRows(state.clients, data.clients, data.history_start, data.sequence, data.reset);
    state.sequence = data.sequence; state.started = data.started;
    const clients = [...state.clients.values()].sort(compareClients);
    renderTable(byId('interfaces-body'), interfaceRows, [...state.interfaces.values()], false);
    renderTable(byId('clients-body'), clientRows, clients, true);
    byId('interface-count').textContent = data.interfaces.length;
    byId('client-count').textContent = data.clients.length;
    const warnings = data.interfaces.flatMap(i => i.error ? [`${i.name}: ${i.error}`] : []);
    const drops = data.interfaces.reduce((sum,i) => sum + i.drops, 0);
    if (drops) warnings.push(`Dropped ${drops.toLocaleString('en-US')} captured packets; client rates may be understated.`);
    if (data.client_limit_hits) warnings.push('Client limit reached; some clients are not included.');
    byId('notice').hidden = !warnings.length; byId('notice-message').textContent = warnings.join('; ');
    byId('notice-close').hidden = !drops;
    byId('connection').className = 'connection'; byId('connection-text').textContent = 'Live';
    byId('updated').textContent = `Updated ${new Date().toLocaleTimeString('en-GB', {hour12:false})}`;
  }

  async function fetchStats(full, resetDrops = false) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);
    try {
      const query = full || state.sequence === null ? '' : `?since=${state.sequence}`;
      const response = await fetch(resetDrops ? '/api/drops/reset' : `/api/stats${query}`, {
        method:resetDrops ? 'POST' : 'GET', headers:resetDrops ? {'X-Requested-With':'iftop-webui'} : {},
        cache:'no-store', signal:controller.signal
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await response.json();
    } finally { clearTimeout(timeout); }
  }

  async function refresh() {
    const version = resetVersion;
    try {
      if (byId('notice-close').disabled) return;
      let data = await fetchStats(false);
      // A newly learned MAC may inherit history from an earlier IP identity.
      if (!data.reset && ((state.started !== null && state.started !== data.started) || data.clients.some(row => !state.clients.has(row.id)))) data = await fetchStats(true);
      if (version === resetVersion) render(data);
    } catch {
      if (version !== resetVersion) return;
      byId('connection').className = 'connection offline';
      byId('connection-text').textContent = 'Disconnected; retrying';
      byId('updated').textContent = state.sequence === null ? 'Waiting for server' : 'Showing last data';
    } finally { setTimeout(refresh, 1000); }
  }

  byId('notice-close').addEventListener('click', async () => {
    const button = byId('notice-close');
    button.disabled = true; resetVersion++;
    try {
      render(await fetchStats(true, true));
    } catch {
      byId('notice-message').textContent += ' Could not clear packet-drop counters; try again.';
    } finally { button.disabled = false; }
  });

  const redraw = () => {
    for (const rows of [interfaceRows, clientRows]) for (const tr of rows.values()) draw(tr.canvas, tr.series);
  };
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(redraw).observe(document.querySelector('main'));
  else window.addEventListener('resize', redraw);
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', redraw);
  refresh();
}
