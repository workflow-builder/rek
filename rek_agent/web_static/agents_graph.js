/* Agent network: a dense, live force-directed diagram of every agent task in the
   selected scope. Circles are delegated agent tasks (colored by role, sized by
   real activity: turns, facts, experiments, findings, traffic). Role bars across
   the top are the owners; green links are messages to/from the owning role; the
   grey mesh is the shared message board — agents linked when they worked the same
   asset or host, ran under the same worker, or built on one another's facts.
   Every mark is derived from run state. */
const AgentsGraph = (() => {
  const SVG = 'http://www.w3.org/2000/svg';
  const ACRONYMS = { xss: 'XSS', cors: 'CORS', api: 'API', js: 'JS', web: 'Web', ssrf: 'SSRF', idor: 'IDOR', dns: 'DNS', ct: 'CT', ai: 'AI', oob: 'OOB', mcp: 'MCP' };
  const HUES = [205, 150, 32, 275, 350, 190, 95, 320, 255, 60, 15, 230, 125, 300, 45];
  const W = 1040, H = 720, MAX_NODES = 340, MAX_GREY = 950;
  let positions = {}, roleHue = {}, hueIdx = 0, signature = '', nodes = [], anchors = [], edges = [], roleCounts = {}, highlight = null;

  const $ = id => document.getElementById(id);
  const roleHueFor = role => { if (!(role in roleHue)) { roleHue[role] = HUES[hueIdx % HUES.length]; hueIdx++; } return roleHue[role]; };
  const roleColor = role => `hsl(${roleHueFor(role)} 60% 52%)`;
  const parse = t => { try { const v = JSON.parse(t || '{}'); return v && typeof v === 'object' ? v : {}; } catch { return {}; } };
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const clip = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
  function roleName(role) {
    const words = String(role || 'worker').split('-').map(w => ACRONYMS[w] || w);
    words[0] = words[0][0].toUpperCase() + words[0].slice(1);
    return words.join(' ');
  }
  function hostOf(task) {
    const g = parse(task.goal);
    let h = g.host || g.domain || '';
    if (!h && g.url) { try { h = new URL(g.url).host; } catch {} }
    return h || '';
  }
  function objective(task) {
    const g = parse(task.goal);
    let where = g.url || g.domain || g.host || '';
    try { const u = new URL(where); where = u.pathname === '/' ? u.host : u.pathname; } catch {}
    return (g.parameter ? g.parameter + ' · ' : '') + (where || g.objective || String(task.skill || '').replaceAll('-', ' ') || roleName(task.role));
  }

  function build(state) {
    let tasks = state.tasks || [];
    const facts = {}, exps = {}, finds = {}, factAsset = {};
    const bump = (m, id, by) => { if (id != null && id !== '') m[id] = (m[id] || 0) + by; };
    for (const f of state.facts || []) { bump(facts, f.task_id, 1); if (f.asset_id != null && f.task_id != null) (factAsset[f.asset_id] = factAsset[f.asset_id] || new Set()).add('t' + f.task_id); }
    for (const e of state.experiments || []) bump(exps, e.task_id, 1);
    for (const f of state.findings || []) bump(finds, f.task_id, 1);
    nodes = tasks.map(t => {
      const role = t.role || 'worker';
      const act = 1 + (+t.turns || 0) * 0.35 + (facts[t.id] || 0) + (exps[t.id] || 0) * 1.5 + (finds[t.id] || 0) * 2.6 + (t.status === 'completed' ? 1 : 0);
      return {
        id: 't' + t.id, taskId: t.id, role, status: t.status, asset: t.asset_id, agent: t.agent_id,
        host: hostOf(t), label: objective(t), activity: act, turns: +t.turns || 0,
        facts: facts[t.id] || 0, finds: finds[t.id] || 0,
        r: 5 + Math.min(28, Math.sqrt(act) * 4.3),
        finding: (finds[t.id] || 0) > 0, failed: t.status === 'failed', queued: t.status === 'queued', running: t.status === 'running',
      };
    });
    if (nodes.length > MAX_NODES) nodes = [...nodes].sort((a, b) => b.activity - a.activity).slice(0, MAX_NODES);
    const ids = new Set(nodes.map(n => n.id));
    roleCounts = {};
    for (const n of nodes) roleCounts[n.role] = (roleCounts[n.role] || 0) + 1;
    const roles = Object.keys(roleCounts).sort((a, b) => roleCounts[b] - roleCounts[a]);
    anchors = roles.map((role, i) => ({ id: 'r' + role, role, anchor: true, x: W * (i + 0.5) / roles.length, y: 44 }));
    // edges
    edges = [];
    const greySet = new Set();
    const grey = (a, b) => {
      if (a === b || !ids.has(a) || !ids.has(b) || edges.length - nodes.length > MAX_GREY) return;
      const key = a < b ? a + '|' + b : b + '|' + a;
      if (greySet.has(key)) return; greySet.add(key);
      edges.push({ a, b, kind: 'grey' });
    };
    for (const n of nodes) edges.push({ a: n.id, b: 'r' + n.role, kind: 'green' });
    const linkGroup = (groups, fan) => {
      for (const arr of Object.values(groups)) {
        const g = arr.filter(id => ids.has(id)); g.sort();
        for (let i = 0; i < g.length; i++) for (let j = 1; j <= fan && i + j < g.length; j++) grey(g[i], g[i + j]);
      }
    };
    const by = key => { const m = {}; for (const n of nodes) { const v = n[key]; if (v != null && v !== '') (m[v] = m[v] || []).push(n.id); } return m; };
    linkGroup(by('asset'), 3);
    linkGroup(by('host'), 2);
    linkGroup(by('agent'), 1);
    for (const set of Object.values(factAsset)) linkGroup({ g: [...set] }, 2);
    return roles;
  }

  function relax(steps, temp0) {
    for (const a of anchors) positions[a.id] = { x: a.x, y: a.y, fixed: true };
    const live = new Set(nodes.map(n => n.id).concat(anchors.map(a => a.id)));
    for (const key of Object.keys(positions)) if (!live.has(key)) delete positions[key];
    for (const n of nodes) if (!positions[n.id]) { const a = positions['r' + n.role] || { x: W / 2, y: 60 }; positions[n.id] = { x: a.x + (Math.random() - 0.5) * 160, y: a.y + 100 + Math.random() * 200 }; }
    const k = Math.max(26, Math.sqrt((W * H) / Math.max(nodes.length, 1)) * 0.5);
    const cutoff = k * 2.4;   // local repulsion only — avoids the ring/donut artifact
    let temp = temp0;
    for (let s = 0; s < steps; s++) {
      const disp = {};
      for (const n of nodes) disp[n.id] = { x: 0, y: 0 };
      for (let i = 0; i < nodes.length; i++) {
        const pi = positions[nodes[i].id];
        for (let j = i + 1; j < nodes.length; j++) {
          const pj = positions[nodes[j].id];
          let dx = pi.x - pj.x, dy = pi.y - pj.y, d = Math.hypot(dx, dy);
          if (d > cutoff) continue;
          if (d < 0.01) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d = Math.hypot(dx, dy) || 0.01; }
          const f = (k * k) / d;
          disp[nodes[i].id].x += dx / d * f; disp[nodes[i].id].y += dy / d * f;
          disp[nodes[j].id].x -= dx / d * f; disp[nodes[j].id].y -= dy / d * f;
        }
      }
      for (const e of edges) {
        const pa = positions[e.a], pb = positions[e.b];
        if (!pa || !pb) continue;
        let dx = pb.x - pa.x, dy = pb.y - pa.y, d = Math.hypot(dx, dy) || 0.01;
        const rest = e.kind === 'green' ? 210 : 58;
        const stiff = e.kind === 'green' ? 0.012 : 0.14;
        const f = (d - rest) * stiff, ux = dx / d * f, uy = dy / d * f;
        if (disp[e.a] && !pa.fixed) { disp[e.a].x += ux; disp[e.a].y += uy; }
        if (disp[e.b] && !pb.fixed) { disp[e.b].x -= ux; disp[e.b].y -= uy; }
      }
      for (const n of nodes) {
        const p = positions[n.id], d = disp[n.id];
        p.x += (W / 2 - p.x) * 0.03; p.y += (H * 0.56 - p.y) * 0.03;
        const len = Math.hypot(d.x, d.y) || 0.01;
        p.x += d.x / len * Math.min(len, temp); p.y += d.y / len * Math.min(len, temp);
        p.x = Math.max(n.r + 6, Math.min(W - n.r - 6, p.x));
        p.y = Math.max(88, Math.min(H - n.r - 6, p.y));
      }
      temp *= 0.95;
    }
  }

  function el(name, attrs, cls) {
    const e = document.createElementNS(SVG, name);
    for (const k in attrs) {
      if (k === 'opacity') { if (attrs[k] !== '') e.style.opacity = attrs[k]; }  // inline style beats CSS
      else e.setAttribute(k, attrs[k]);
    }
    if (cls) e.setAttribute('class', cls);
    return e;
  }

  function render(state) {
    const svg = $('agentNetSvg'), empty = $('agentNetEmpty'), meta = $('agentGraphMeta');
    if (!svg) return;
    let roles = [];
    if (state && (state.tasks || []).length) roles = build(state);
    else { nodes = []; anchors = []; edges = []; roleCounts = {}; }
    if (!nodes.length) {
      svg.replaceChildren(); svg.style.display = 'none';
      if (empty) empty.hidden = false;
      if (meta) meta.textContent = state && state.target ? 'No agent tasks yet' : 'No run selected';
      renderLegend([]);
      return;
    }
    if (empty) empty.hidden = true;
    svg.style.display = '';
    const sig = nodes.map(n => n.id + ':' + Math.round(n.r)).join(',') + '|' + edges.length;
    if (sig !== signature) { relax(80, W / 9); signature = sig; } else { relax(6, 10); }
    const bw = Math.min(150, W / anchors.length - 12);
    let minX = 1e9, minY = 1e9, maxX = -1e9, maxY = -1e9;
    for (const a of anchors) { const p = positions[a.id]; minX = Math.min(minX, p.x - bw / 2); maxX = Math.max(maxX, p.x + bw / 2); minY = Math.min(minY, p.y - 16); maxY = Math.max(maxY, p.y + 14); }
    for (const n of nodes) { const p = positions[n.id]; minX = Math.min(minX, p.x - n.r); maxX = Math.max(maxX, p.x + n.r); minY = Math.min(minY, p.y - n.r - 15); maxY = Math.max(maxY, p.y + n.r); }
    const pad = 28;
    svg.setAttribute('viewBox', `${minX - pad} ${minY - pad} ${(maxX - minX) + pad * 2} ${(maxY - minY) + pad * 2}`);
    svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    const frag = document.createDocumentFragment();
    const dim = n => highlight && n.role !== highlight;
    // grey message board (curved) under green owner links
    for (const e of edges) {
      if (e.kind !== 'grey') continue;
      const pa = positions[e.a], pb = positions[e.b]; if (!pa || !pb) continue;
      const mx = (pa.x + pb.x) / 2, my = (pa.y + pb.y) / 2, dx = pb.x - pa.x, dy = pb.y - pa.y, len = Math.hypot(dx, dy) || 1;
      const cx = mx - dy / len * len * 0.12, cy = my + dx / len * len * 0.12;
      const na = nodes.find(n => n.id === e.a), nb = nodes.find(n => n.id === e.b);
      const hidden = highlight && (!na || na.role !== highlight) && (!nb || nb.role !== highlight);
      frag.appendChild(el('path', { d: `M${pa.x} ${pa.y}Q${cx} ${cy} ${pb.x} ${pb.y}`, opacity: hidden ? 0.05 : '' }, 'net-edge grey'));
    }
    for (const e of edges) {
      if (e.kind !== 'green') continue;
      const pa = positions[e.a], pb = positions[e.b]; if (!pa || !pb) continue;
      const na = nodes.find(n => n.id === e.a);
      frag.appendChild(el('line', { x1: pa.x, y1: pa.y, x2: pb.x, y2: pb.y, opacity: na && dim(na) ? 0.05 : '' }, 'net-edge green'));
    }
    // owner bars
    for (const a of anchors) {
      const p = positions[a.id];
      frag.appendChild(el('rect', { x: p.x - bw / 2, y: p.y - 15, width: bw, height: 26, rx: 7, fill: roleColor(a.role), opacity: highlight && a.role !== highlight ? 0.35 : 0.95 }, 'net-anchor'));
      const t = el('text', { x: p.x, y: p.y + 3 }, 'net-anchor-text');
      t.textContent = clip(`${roleName(a.role)} (${roleCounts[a.role]})`, Math.max(6, Math.floor(bw / 6.6)));
      frag.appendChild(t);
    }
    // nodes
    for (const n of nodes) {
      const p = positions[n.id];
      const c = el('circle', { cx: p.x, cy: p.y, r: n.r, fill: roleColor(n.role), opacity: dim(n) ? 0.1 : n.failed ? 0.4 : n.queued ? 0.5 : 0.9 }, 'net-node' + (n.finding ? ' finding' : '') + (n.failed ? ' failed' : '') + (n.running ? ' running' : ''));
      c.dataset.id = n.id;
      c.dataset.tip = `${roleName(n.role)} · ${n.status}${n.host ? ' · ' + n.host : ''}\n${n.label}\n${n.turns} turns · ${n.facts} facts${n.finds ? ' · ' + n.finds + ' findings' : ''}`;
      frag.appendChild(c);
    }
    const labelled = new Set([...nodes].sort((a, b) => b.activity - a.activity).slice(0, 22).map(n => n.id));
    for (const n of nodes) {
      if ((!labelled.has(n.id) && !n.finding) || dim(n)) continue;
      const p = positions[n.id];
      const t = el('text', { x: p.x, y: p.y - n.r - 4 }, 'net-label');
      t.textContent = clip(n.label, 22);
      frag.appendChild(t);
    }
    svg.replaceChildren(frag);
    if (meta) {
      const f = nodes.filter(n => n.finding).length, run = nodes.filter(n => n.running).length;
      meta.textContent = `${nodes.length} agent task${nodes.length === 1 ? '' : 's'} · ${roles.length} role${roles.length === 1 ? '' : 's'}${run ? ` · ${run} active` : ''}${f ? ` · ${f} with findings` : ''}`;
    }
    renderLegend(roles);
  }

  function renderLegend(roles) {
    const box = $('agentNetLegend');
    if (!box) return;
    if (!roles.length) { box.innerHTML = ''; return; }
    box.innerHTML = roles.map(r =>
      `<button class="net-key${highlight === r ? ' on' : ''}" data-role="${esc(r)}"><i class="net-swatch" style="background:${roleColor(r)}"></i>${esc(roleName(r))} <b>${roleCounts[r]}</b></button>`
    ).join('')
      + `<span class="net-key static"><i class="net-line green"></i>Messages to &amp; from the owning role</span>`
      + `<span class="net-key static"><i class="net-line grey"></i>Shared message board (agent to agent)</span>`;
  }

  function bind() {
    const svg = $('agentNetSvg'), tip = $('chartTip'), legend = $('agentNetLegend');
    if (svg && tip && !svg.dataset.bound) {
      svg.dataset.bound = '1';
      svg.addEventListener('mouseover', e => { const n = e.target.closest('.net-node'); if (!n) return; tip.textContent = n.dataset.tip || ''; tip.hidden = false; });
      svg.addEventListener('mousemove', e => { if (tip.hidden) return; tip.style.left = (e.clientX + 14) + 'px'; tip.style.top = (e.clientY + 14) + 'px'; });
      svg.addEventListener('mouseout', e => { if (e.target.closest('.net-node')) tip.hidden = true; });
    }
    if (legend && !legend.dataset.bound) {
      legend.dataset.bound = '1';
      legend.addEventListener('click', e => { const b = e.target.closest('.net-key[data-role]'); if (!b) return; highlight = highlight === b.dataset.role ? null : b.dataset.role; render(window.__agentGraphState || null); });
    }
  }

  return {
    render(state) { window.__agentGraphState = state; bind(); render(state); },
    reset() { positions = {}; signature = ''; highlight = null; },
  };
})();
