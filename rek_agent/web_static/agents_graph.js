/* Presentation of recorded task metadata. Links show shared records and role ownership. */
const AgentsGraph = (() => {
  const SVG = 'http://www.w3.org/2000/svg';
  const ACRONYMS = { xss: 'XSS', cors: 'CORS', api: 'API', js: 'JS', web: 'Web', ssrf: 'SSRF', idor: 'IDOR', dns: 'DNS', ct: 'CT', ai: 'AI', oob: 'OOB', mcp: 'MCP' };
  const HUES = [205, 150, 32, 275, 350, 190, 95, 320, 255, 60, 15, 230, 125, 300, 45];
  const TAU = Math.PI * 2, MAX_GREY = 950, MAX_ZOOM = 16;
  let positions = {}, roleHue = {}, hueIdx = 0, signature = '', nodes = [], anchors = [], edges = [], roleCounts = {};
  let nodeById = new Map(), nodeElements = new Map(), edgeElements = [], labelElements = [];
  let runKey = null, view = null, bounds = null, selected = null, highlight = null, allLabels = false;
  let outerRadius = 360, overviewBounds = null, roleLabels = [], currentState = null, lastData = null, labelFrame = 0;
  let targetView = null, cameraFrame = 0, cameraTime = 0, restoringFocus = false;
  const pointers = new Map();
  let gesture = null, dragged = false, movingNode = null, redrawFrame = 0, lastTap = null;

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
        r: 3 + Math.min(3.5, Math.sqrt(act) * .75),
        finding: (finds[t.id] || 0) > 0, failed: t.status === 'failed', queued: t.status === 'queued', running: t.status === 'running',
      };
    });
    const ids = new Set(nodes.map(n => n.id));
    roleCounts = {};
    for (const n of nodes) roleCounts[n.role] = (roleCounts[n.role] || 0) + 1;
    const roles = Object.keys(roleCounts).sort((a, b) => a.localeCompare(b));
    nodeById = new Map(nodes.map(n => [n.id, n]));
    // edges
    edges = [];
    const greySet = new Set();
    const grey = (a, b) => {
      if (a === b || !ids.has(a) || !ids.has(b) || greySet.size >= MAX_GREY) return;
      const key = a < b ? a + '|' + b : b + '|' + a;
      if (greySet.has(key)) return; greySet.add(key);
      edges.push({ a, b, kind: 'grey' });
    };
    for (const n of nodes) edges.push({ a: n.id, b: 'r' + n.role, kind: 'ownership' });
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

  function polar(radius, angle) {
    return { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius };
  }

  function circularLayout(roles) {
    const inner = 230, pitch = 22, spacing = 21;
    const gap = Math.min(.085, TAU / roles.length * .18);
    const weight = role => Math.max(4, Math.sqrt(roleCounts[role]));
    const total = roles.reduce((sum, role) => sum + weight(role), 0);
    let angle = -Math.PI / 2;
    anchors = roles.map(role => {
      const span = (TAU - gap * roles.length) * weight(role) / total;
      const start = angle + gap / 2, middle = start + span / 2;
      angle += span + gap;
      return { id: 'r' + role, role, start, span, angle: middle, ...polar(172, middle) };
    });
    const capacity = (a, row) => Math.max(1, Math.floor((inner + row * pitch) * a.span / spacing));
    let rings = 5;
    for (const a of anchors) {
      let slots = 0, rows = 0;
      while (slots < roleCounts[a.role]) slots += capacity(a, rows++);
      rings = Math.max(rings, rows);
    }
    outerRadius = inner + (rings - 1) * pitch;
    const previous = positions;
    positions = {};
    for (const a of anchors) {
      positions[a.id] = { x: a.x, y: a.y };
      const tasks = nodes.filter(n => n.role === a.role).sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }));
      const slots = [];
      for (let row = 0; row < rings; row++) {
        const count = capacity(a, row);
        for (let col = 0; col < count; col++) slots.push(polar(inner + row * pitch, a.start + (col + .5) / count * a.span));
      }
      tasks.forEach((node, i) => {
        const slot = slots[Math.floor((i + .5) * slots.length / tasks.length)];
        positions[node.id] = previous[node.id]?.fixed ? previous[node.id] : slot;
      });
      a.label = polar(outerRadius + 45, a.angle);
      a.align = Math.cos(a.angle) > .18 ? 'start' : Math.cos(a.angle) < -.18 ? 'end' : 'middle';
    }
    // Keep neighbouring group captions separated, including many small roles.
    for (const side of ['start', 'end', 'middle']) {
      const group = anchors.filter(a => a.align === side).sort((a, b) => a.label.y - b.label.y);
      let last = -Infinity;
      for (const a of group) { a.label.y = Math.max(a.label.y, last + 48); last = a.label.y; }
    }
    let minY = -outerRadius - 80, maxY = outerRadius + 80;
    for (const a of anchors) { minY = Math.min(minY, a.label.y - 35); maxY = Math.max(maxY, a.label.y + 45); }
    overviewBounds = { x: -outerRadius - 285, y: minY, w: (outerRadius + 285) * 2, h: maxY - minY };
    viewportBounds();
  }

  function viewportBounds() {
    if (!overviewBounds) return;
    const svg = $('agentNetSvg'), compact = svg.clientWidth > 0 && svg.clientWidth < 560;
    svg.classList.toggle('compact-map', compact);
    const radius = outerRadius + 42;
    bounds = compact ? { x: -radius, y: -radius, w: radius * 2, h: radius * 2 } : { ...overviewBounds };
  }

  function resize() {
    const fitted = view && bounds && !targetView && Math.abs(view.w / bounds.w - 1) < .001 && Math.abs(view.x - bounds.x) < .1 && Math.abs(view.y - bounds.y) < .1;
    viewportBounds();
    if (fitted) view = { ...bounds };
    applyView();
  }

  function el(name, attrs = {}, cls) {
    const e = document.createElementNS(SVG, name);
    for (const [key, value] of Object.entries(attrs)) e.setAttribute(key, value);
    if (cls) e.setAttribute('class', cls);
    return e;
  }

  function textAt(text, x, y, cls, attrs = {}) {
    const e = el('text', { x, y, ...attrs }, cls);
    e.textContent = text;
    return e;
  }

  function arc(radius, start, span) {
    const p = polar(radius, start), q = polar(radius, start + span);
    return `M${p.x} ${p.y}A${radius} ${radius} 0 ${span > Math.PI ? 1 : 0} 1 ${q.x} ${q.y}`;
  }

  function edgePath(edge) {
    const a = positions[edge.a], b = positions[edge.b];
    if (edge.kind === 'ownership') return `M${a.x} ${a.y}Q${b.x * 1.15} ${b.y * 1.15} ${b.x} ${b.y}`;
    return `M${a.x} ${a.y}Q${(a.x + b.x) * .23} ${(a.y + b.y) * .23} ${b.x} ${b.y}`;
  }

  function render(state) {
    const svg = $('agentNetSvg'), empty = $('agentNetEmpty'), meta = $('agentGraphMeta');
    if (!svg) return;
    if (state?.run_id !== runKey) { reset(); runKey = state?.run_id; }
    const roles = build(state || {});
    currentState = state;
    if (!nodes.length) {
      stopCamera(); svg.replaceChildren(); svg.style.display = 'none'; empty.hidden = false;
      meta.textContent = state?.target ? 'No agent tasks yet' : 'No run selected';
      bounds = view = null; selected = highlight = null;
      updateSelection(); renderLegend([]); applyView();
      return;
    }
    empty.hidden = true; svg.style.display = '';
    // Status/activity updates keep the geometry. Only membership changes lay out the map.
    const sig = nodes.map(n => n.id + ':' + n.role).sort().join('|');
    if (sig !== signature) { circularLayout(roles); signature = sig; }
    if (!nodeById.has(selected)) selected = null;
    if (highlight && !roleCounts[highlight]) highlight = null;
    if (!view) view = { ...bounds };
    svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    const focused = svg.contains(document.activeElement) ? document.activeElement.dataset.id || document.activeElement.dataset.role : null;
    const frag = document.createDocumentFragment();
    const guides = el('g', { 'aria-hidden': 'true' }, 'net-guides');
    for (const radius of [172, 230, (230 + outerRadius) / 2, outerRadius + 18]) {
      guides.appendChild(el('circle', { cx: 0, cy: 0, r: radius }, 'net-orbit'));
    }
    for (const a of anchors) guides.appendChild(el('path', { d: arc(outerRadius + 18, a.start, a.span), stroke: roleColor(a.role) }, 'net-sector'));
    frag.appendChild(guides);

    edgeElements = [];
    for (const kind of ['grey', 'ownership']) {
      const group = el('g', { 'aria-hidden': 'true' }, 'net-links');
      for (const edge of edges.filter(e => e.kind === kind)) {
        const path = el('path', { d: edgePath(edge) }, 'net-edge ' + kind);
        if (kind === 'ownership') path.setAttribute('stroke', roleColor(nodeById.get(edge.a).role));
        edgeElements.push({ edge, path }); group.appendChild(path);
      }
      frag.appendChild(group);
    }
    const centre = el('g', { 'aria-hidden': 'true' }, 'net-centre');
    centre.appendChild(el('circle', { cx: 0, cy: 0, r: 126 }, 'net-centre-disc'));
    centre.appendChild(textAt('RECORDED TASKS', 0, -38, 'net-centre-title'));
    centre.appendChild(textAt(nodes.length.toLocaleString(), 0, 28, 'net-centre-total'));
    centre.appendChild(textAt(`${roles.length} ${roles.length === 1 ? 'role' : 'roles'} · ${nodes.filter(n => n.status === 'completed').length.toLocaleString()} completed`, 0, 65, 'net-centre-subtitle'));
    frag.appendChild(centre);

    roleLabels = [];
    for (const a of anchors) {
      const g = el('g', { tabindex: 0, role: 'button', 'aria-label': `Explore ${roleName(a.role)} · ${roleCounts[a.role]} ${roleCounts[a.role] === 1 ? 'task' : 'tasks'}`, 'data-role': a.role }, 'net-role');
      const p = polar(outerRadius + 24, a.angle);
      const caption = el('g', { 'data-role': a.role, 'aria-hidden': 'true' }, 'net-role-caption');
      caption.appendChild(el('path', { d: `M${p.x} ${p.y}L${a.label.x} ${a.label.y - 5}` }, 'net-caption-line'));
      g.appendChild(el('circle', { cx: a.x, cy: a.y, r: 24 }, 'net-role-hit'));
      g.appendChild(el('circle', { cx: a.x, cy: a.y, r: 13, stroke: roleColor(a.role) }, 'net-role-halo'));
      g.appendChild(el('circle', { cx: a.x, cy: a.y, r: 5, fill: roleColor(a.role) }, 'net-role-core'));
      caption.appendChild(textAt(clip(roleName(a.role), 28), a.label.x, a.label.y, 'net-role-name', { 'text-anchor': a.align }));
      caption.appendChild(textAt(`${roleCounts[a.role].toLocaleString()} ${roleCounts[a.role] === 1 ? 'task' : 'tasks'}`, a.label.x, a.label.y + 26, 'net-role-count', { 'text-anchor': a.align }));
      roleLabels.push({ a, name: caption.querySelector('.net-role-name'), count: caption.querySelector('.net-role-count') });
      const title = el('title'); title.textContent = roleName(a.role); g.appendChild(title);
      frag.append(g, caption);
    }
    nodeElements = new Map(); labelElements = [];
    const taskLayer = el('g', {}, 'net-tasks');
    const labelLayer = el('g', { 'aria-hidden': 'true' }, 'net-labels');
    for (const node of nodes) {
      const p = positions[node.id];
      const c = el('circle', { cx: p.x, cy: p.y, r: node.r, fill: roleColor(node.role), tabindex: 0, role: 'button', 'data-id': node.id,
        'aria-label': `Task ${node.taskId} · ${roleName(node.role)} · ${node.status} · ${node.label}` },
      'net-node' + (node.finding ? ' finding' : '') + (node.failed ? ' failed' : '') + (node.running ? ' running' : ''));
      c.dataset.tip = `${roleName(node.role)} · ${node.status}\n${node.label}\n${node.turns} turns · ${node.facts} facts`;
      nodeElements.set(node.id, c); taskLayer.appendChild(c);
      const label = textAt(clip(node.label, 38), p.x, p.y, 'net-label', { 'data-id': node.id });
      label.style.opacity = '0'; labelLayer.appendChild(label); labelElements.push({ node, label });
    }
    frag.append(taskLayer, labelLayer); svg.replaceChildren(frag);
    meta.textContent = `${nodes.length.toLocaleString()} / ${(state.tasks || []).length.toLocaleString()} ${nodes.length === 1 ? 'task' : 'tasks'} · ${roles.length} ${roles.length === 1 ? 'role' : 'roles'}`;
    applyView(); updateEmphasis(); renderLegend(roles); updateSelection();
    if (focused && !pointers.size) {
      const target = nodeElements.get(focused) || [...svg.querySelectorAll('.net-role')].find(e => e.dataset.role === focused);
      restoringFocus = true; target?.focus({ preventScroll: true }); restoringFocus = false;
    }
  }

  function renderLegend(roles) {
    $('agentNetLegend').innerHTML = roles.map(role =>
      `<button aria-pressed="${highlight === role}" class="net-key${highlight === role ? ' on' : ''}" data-role="${esc(role)}"><i class="net-swatch" style="background:${roleColor(role)}"></i>${esc(roleName(role))} <b>${roleCounts[role]}</b></button>`
    ).join('') + (roles.length ? '<span class="net-key static">Colour = role · Size = activity · Lines = related tasks (up to 950 shared links)</span>' : '');
  }

  function updateEmphasis() {
    for (const node of nodes) {
      const e = nodeElements.get(node.id), dim = selected ? node.id !== selected : highlight && node.role !== highlight;
      e.style.opacity = dim ? '.18' : node.queued || node.failed ? '.55' : '1';
      e.classList.toggle('selected', selected === node.id); e.setAttribute('aria-pressed', String(selected === node.id));
    }
    for (const { edge, path } of edgeElements) {
      const related = selected ? edge.a === selected || edge.b === selected : highlight && (nodeById.get(edge.a)?.role === highlight || nodeById.get(edge.b)?.role === highlight);
      path.style.opacity = selected || highlight ? related ? edge.kind === 'grey' ? (selected ? '.45' : '.12') : '.4' : '.018' : edge.kind === 'grey' ? '.04' : '.18';
    }
    for (const e of $('agentNetSvg').querySelectorAll('.net-role, .net-role-caption')) {
      e.style.opacity = highlight && e.dataset.role !== highlight ? '.28' : '1';
      e.setAttribute('aria-pressed', String(e.dataset.role === highlight));
    }
    nodeElements.get(selected)?.parentNode.appendChild(nodeElements.get(selected));
    scheduleLabels();
  }

  function scheduleLabels() {
    if (!labelFrame) labelFrame = requestAnimationFrame(() => { labelFrame = 0; updateLabels(); });
  }

  function updateLabels() {
    const svg = $('agentNetSvg'), matrix = svg.getScreenCTM(), scale = matrix?.a;
    if (!scale || !view) return;
    const viewport = svg.getBoundingClientRect(), zoom = bounds.w / view.w, bins = new Map(), cell = 96;
    const keys = box => {
      const out = [];
      for (let x = Math.floor(box.left / cell); x <= Math.floor(box.right / cell); x++)
        for (let y = Math.floor(box.top / cell); y <= Math.floor(box.bottom / cell); y++) out.push(x + ',' + y);
      return out;
    };
    const add = box => { for (const key of keys(box)) { if (!bins.has(key)) bins.set(key, []); bins.get(key).push(box); } };
    const hits = (a, b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
    for (const node of nodes) {
      const p = positions[node.id], x = p.x * scale + matrix.e, y = p.y * scale + matrix.f, r = node.r * scale + 2;
      if (x + r < viewport.left || x - r > viewport.right || y + r < viewport.top || y - r > viewport.bottom) continue;
      add({ id: node.id, left: x - r, right: x + r, top: y - r, bottom: y + r });
    }
    for (const role of svg.querySelectorAll('.net-role-name, .net-role-count')) {
      const r = role.getBoundingClientRect(); add({ left: r.left - 3, right: r.right + 3, top: r.top - 3, bottom: r.bottom + 3 });
    }
    const candidates = [...labelElements].sort((a, b) => (b.node.id === selected) - (a.node.id === selected) || b.node.activity - a.node.activity || a.node.id.localeCompare(b.node.id));
    const measure = [];
    for (const entry of candidates) {
      const { node, label } = entry, p = positions[node.id];
      const eligible = node.id === selected || ((!highlight || highlight === node.role) && !selected && (allLabels || zoom >= 1.8));
      label.classList.toggle('selected-label', node.id === selected);
      label.style.fontSize = (12 / scale) + 'px';
      label.setAttribute('x', p.x); label.setAttribute('y', p.y - node.r - 7 / scale);
      label.textContent = clip(node.label, node.id === selected ? 65 : 38);
      if (eligible) measure.push(entry); else label.style.opacity = '0';
    }
    // All writes precede measurements; navigating never measures hundreds of labels per frame.
    const measured = measure.map(entry => ({ ...entry, rect: entry.label.getBoundingClientRect() }));
    for (const { node, label, rect: r } of measured) {
      const box = { id: node.id, left: r.left - 4, right: r.right + 4, top: r.top - 3, bottom: r.bottom + 3 };
      const outside = box.left < viewport.left + 8 || box.right > viewport.right - 8 || box.top < viewport.top + 8 || box.bottom > viewport.bottom - 8;
      const collision = keys(box).some(key => (bins.get(key) || []).some(other => other.id !== node.id && hits(box, other)));
      const visible = !outside && (node.id === selected || !collision);
      label.style.opacity = visible ? '1' : '0';
      if (visible) add(box);
    }
  }

  function applyView(moving = false) {
    if (view) $('agentNetSvg').setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
    const zoom = view && bounds ? bounds.w / view.w : 1;
    $('graphZoom').textContent = Math.round(zoom * 100) + '%';
    $('graphLevel').textContent = highlight ? roleName(highlight) : zoom < 1.8 ? 'Overview' : zoom < 4 ? 'Explore groups' : 'Task detail';
    $('graphZoomIn').disabled = !view || zoom >= MAX_ZOOM - .001;
    $('graphZoomOut').disabled = !view || zoom <= .5 + .001;
    $('graphFit').disabled = !view;
    $('graphFocus').disabled = !selected || !view;
    if (view) {
      const svg = $('agentNetSvg'), scale = Math.min(svg.clientWidth / view.w, svg.clientHeight / view.h);
      if (scale > 0) {
        for (const { a, name, count } of roleLabels) {
          name.style.fontSize = Math.min(22, 14 / scale) + 'px';
          count.style.fontSize = Math.min(18, 11 / scale) + 'px';
          count.setAttribute('y', a.label.y + Math.min(26, 17 / scale));
        }
        if (moving && selected) {
          const entry = labelElements.find(item => item.node.id === selected);
          if (entry) { entry.label.style.fontSize = (12 / scale) + 'px'; entry.label.setAttribute('y', positions[selected].y - entry.node.r - 7 / scale); }
        }
      }
    }
    if (!moving) scheduleLabels();
  }

  function stopCamera() {
    cancelAnimationFrame(cameraFrame); cameraFrame = 0; cameraTime = 0; targetView = null;
    $('agentNetSvg')?.classList.remove('is-navigating');
  }

  function animateView(next) {
    targetView = { ...next };
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      view = { ...targetView }; stopCamera(); applyView(); return;
    }
    $('agentNetSvg').classList.add('is-navigating');
    if (cameraFrame) return;
    cameraTime = performance.now();
    function step(time) {
      const dt = Math.min(64, Math.max(1, time - cameraTime)), blend = 1 - Math.exp(-dt / 62);
      cameraTime = time;
      for (const key of ['x', 'y', 'w', 'h']) view[key] += (targetView[key] - view[key]) * blend;
      const remaining = Math.max(...['x', 'y', 'w', 'h'].map(key => Math.abs(targetView[key] - view[key]))) / targetView.w;
      if (remaining < .0004) {
        view = { ...targetView }; stopCamera(); applyView();
      } else { applyView(true); cameraFrame = requestAnimationFrame(step); }
    }
    cameraFrame = requestAnimationFrame(step);
  }

  function zoom(factor, screenPoint) {
    if (!view || !bounds) return;
    const base = targetView || view, old = bounds.w / base.w;
    const next = Math.max(.5, Math.min(MAX_ZOOM, old * factor)), ratio = old / next;
    // Keep the point under the cursor stationary throughout the interpolation.
    const at = screenPoint ? point(screenPoint.x, screenPoint.y) : { x: view.x + view.w / 2, y: view.y + view.h / 2 };
    const ux = (at.x - view.x) / view.w, uy = (at.y - view.y) / view.h;
    animateView({ x: at.x - ux * base.w * ratio, y: at.y - uy * base.h * ratio, w: base.w * ratio, h: base.h * ratio });
  }

  function fit() {
    if (!bounds) return;
    selected = highlight = null;
    updateEmphasis(); updateSelection(); renderLegend(anchors.map(a => a.role));
    animateView(bounds);
  }

  function focusTask(id = selected) {
    const n = nodeById.get(id), p = positions[id];
    if (!n || !bounds) return;
    selected = id; highlight = n.role;
    updateEmphasis(); updateSelection(); renderLegend(anchors.map(a => a.role));
    const svg = $('agentNetSvg'), fitScale = Math.min(svg.clientWidth / bounds.w, svg.clientHeight / bounds.h);
    const level = Math.max(4, Math.min(MAX_ZOOM, 30 / (2 * n.r * fitScale)));
    animateView({ x: p.x - bounds.w / level / 2, y: p.y - bounds.h / level / 2, w: bounds.w / level, h: bounds.h / level });
  }

  function focusRole(role) {
    if (highlight === role && !selected) { fit(); return; }
    highlight = role; selected = null;
    updateEmphasis(); updateSelection(); renderLegend(anchors.map(a => a.role));
    const group = nodes.filter(n => n.role === role).map(n => positions[n.id]);
    const minX = Math.min(...group.map(p => p.x)), maxX = Math.max(...group.map(p => p.x));
    const minY = Math.min(...group.map(p => p.y)), maxY = Math.max(...group.map(p => p.y));
    const level = Math.max(1.25, Math.min(5, Math.min(bounds.w / (maxX - minX + 120), bounds.h / (maxY - minY + 120))));
    animateView({ x: (minX + maxX) / 2 - bounds.w / level / 2, y: (minY + maxY) / 2 - bounds.h / level / 2, w: bounds.w / level, h: bounds.h / level });
  }

  function select(id) {
    selected = id; highlight = nodeById.get(id)?.role || null;
    updateEmphasis(); updateSelection(); renderLegend(anchors.map(a => a.role)); applyView();
  }

  function updateSelection() {
    const box = $('graphSelection'), node = nodeById.get(selected);
    $('graphFocus').disabled = !node || !view; box.replaceChildren();
    if (!node) {
      box.textContent = highlight ? `${roleName(highlight)} · ${roleCounts[highlight]} ${roleCounts[highlight] === 1 ? 'task' : 'tasks'}. Select a task to inspect it, or Fit graph to return.` : 'Select a role to explore its tasks. Select a task to inspect it; double-click to focus.';
      return;
    }
    const text = document.createElement('span');
    text.textContent = `Task ${node.taskId} · ${roleName(node.role)} · ${node.status} · ${node.label} · ${node.turns} turns · ${node.facts} facts`;
    const button = document.createElement('button'); button.textContent = 'Open task details';
    button.onclick = () => { showAgentPane('details'); selectTask(String(node.taskId)); };
    box.append(text, button);
  }

  function point(x, y) {
    const matrix = $('agentNetSvg').getScreenCTM();
    return matrix ? new DOMPoint(x, y).matrixTransform(matrix.inverse()) : null;
  }

  function expand(force) {
    const panel = $('agentPane-graph'), on = typeof force === 'boolean' ? force : !panel.classList.contains('graph-expanded');
    panel.classList.toggle('graph-expanded', on); document.body.classList.toggle('graph-expanded-open', on);
    $('graphExpand').setAttribute('aria-pressed', String(on)); $('graphExpand').textContent = on ? 'Exit expanded view' : 'Expand graph';
  }

  function gestureStart() {
    const [a, b] = [...pointers.values()], mid = { x: (a.x + (b || a).x) / 2, y: (a.y + (b || a).y) / 2 };
    return { view: { ...view }, at: point(mid.x, mid.y), mid, dist: b ? Math.hypot(b.x - a.x, b.y - a.y) : 0 };
  }

  function updateNodePosition(id) {
    const p = positions[id], circle = nodeElements.get(id);
    circle.setAttribute('cx', p.x); circle.setAttribute('cy', p.y);
    for (const { edge, path } of edgeElements) if (edge.a === id || edge.b === id) path.setAttribute('d', edgePath(edge));
    scheduleLabels();
  }

  function reset() {
    stopCamera(); cancelAnimationFrame(labelFrame); cancelAnimationFrame(redrawFrame); labelFrame = redrawFrame = 0;
    positions = {}; signature = ''; highlight = selected = null; view = bounds = null;
    nodeById = new Map(); nodeElements = new Map(); labelElements = []; edgeElements = []; roleLabels = []; overviewBounds = null;
    pointers.clear(); gesture = movingNode = null; lastData = lastTap = null; currentState = null;
    roleHue = {}; hueIdx = 0;
  }

  function bind() {
    const svg = $('agentNetSvg'), tip = $('chartTip');
    if (svg.dataset.bound) return; svg.dataset.bound = '1';
    new ResizeObserver(resize).observe(svg);
    $('graphZoomIn').onclick = () => zoom(1.25);
    $('graphZoomOut').onclick = () => zoom(1 / 1.25);
    $('graphFocus').onclick = () => focusTask(); $('graphFit').onclick = fit;
    $('graphExpand').onclick = () => expand();
    $('graphLabels').onchange = e => { allLabels = e.target.checked; scheduleLabels(); };
    svg.addEventListener('wheel', e => {
      if (!view || pointers.size) return;
      e.preventDefault(); tip.hidden = true;
      const delta = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? svg.clientHeight : 1);
      zoom(Math.exp(-Math.max(-.16, Math.min(.16, delta * .0015))), { x: e.clientX, y: e.clientY });
    }, { passive: false });
    svg.addEventListener('pointerdown', e => {
      if (e.button !== 0 || !view) return;
      stopCamera();
      if (!pointers.size) {
        dragged = false;
        const node = e.target.closest('.net-node');
        movingNode = node ? { id: node.dataset.id, start: { ...positions[node.dataset.id] }, pointer: point(e.clientX, e.clientY) } : null;
      }
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pointers.size > 1) { dragged = true; movingNode = null; }
      gesture = gestureStart(); svg.setPointerCapture(e.pointerId); tip.hidden = true;
      svg.classList.add(movingNode ? 'moving-node' : 'panning');
    });
    svg.addEventListener('pointermove', e => {
      if (!pointers.has(e.pointerId) || !gesture?.at) return;
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      const [a, b] = [...pointers.values()], mid = { x: (a.x + (b || a).x) / 2, y: (a.y + (b || a).y) / 2 };
      if (!dragged && Math.hypot(mid.x - gesture.mid.x, mid.y - gesture.mid.y) < 4) return;
      dragged = true;
      if (movingNode && !b) {
        const current = point(mid.x, mid.y);
        positions[movingNode.id] = { x: movingNode.start.x + current.x - movingNode.pointer.x, y: movingNode.start.y + current.y - movingNode.pointer.y, fixed: true };
        if (selected !== movingNode.id) select(movingNode.id);
        if (!redrawFrame) redrawFrame = requestAnimationFrame(() => { redrawFrame = 0; if (movingNode) updateNodePosition(movingNode.id); });
        return;
      }
      svg.classList.add('is-navigating'); view = { ...gesture.view };
      if (b && gesture.dist) {
        const level = Math.max(.5, Math.min(MAX_ZOOM, bounds.w / view.w * Math.hypot(b.x - a.x, b.y - a.y) / gesture.dist));
        const ratio = view.w / (bounds.w / level);
        view = { x: gesture.at.x - (gesture.at.x - view.x) / ratio, y: gesture.at.y - (gesture.at.y - view.y) / ratio, w: view.w / ratio, h: view.h / ratio };
      }
      applyView(true);
      const current = point(mid.x, mid.y); view.x += gesture.at.x - current.x; view.y += gesture.at.y - current.y;
      applyView(true);
    });
    function release(e) {
      if (!pointers.delete(e.pointerId)) return;
      if (pointers.size) { gesture = gestureStart(); return; }
      if (movingNode && dragged) updateNodePosition(movingNode.id);
      cancelAnimationFrame(redrawFrame); redrawFrame = 0;
      gesture = movingNode = null; svg.classList.remove('panning', 'moving-node', 'is-navigating');
      if (!dragged && e.type === 'pointerup') {
        const element = document.elementFromPoint(e.clientX, e.clientY), node = element?.closest('.net-node'), role = element?.closest('.net-role, .net-role-caption');
        if (node) {
          const now = performance.now(), twice = lastTap?.id === node.dataset.id && now - lastTap.time < 500 && Math.hypot(e.clientX - lastTap.x, e.clientY - lastTap.y) < 16;
          lastTap = twice ? null : { id: node.dataset.id, time: now, x: e.clientX, y: e.clientY };
          if (twice) focusTask(node.dataset.id); else select(node.dataset.id);
        } else if (role) { lastTap = null; focusRole(role.dataset.role); }
        else { lastTap = null; if (selected) { selected = null; updateEmphasis(); updateSelection(); } }
      } else lastTap = null;
      scheduleLabels();
    }
    for (const event of ['pointerup', 'pointercancel', 'lostpointercapture']) svg.addEventListener(event, release);
    svg.addEventListener('keydown', e => {
      if (e.ctrlKey || e.metaKey || e.altKey || !view) return;
      const node = e.target.closest('.net-node'), role = e.target.closest('.net-role, .net-role-caption');
      if ((node || role) && (e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault(); if (node) select(node.dataset.id); else focusRole(role.dataset.role); return;
      }
      const arrows = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
      if (e.key === '+' || e.key === '=') zoom(1.25);
      else if (e.key === '-') zoom(1 / 1.25);
      else if (e.key.toLowerCase() === 'f') focusTask();
      else if (e.key === '0' || e.key === 'Home') fit();
      else if (arrows[e.key]) {
        const base = targetView || view;
        animateView({ ...base, x: base.x + arrows[e.key][0] * base.w * .12, y: base.y + arrows[e.key][1] * base.h * .12 });
      } else return;
      e.preventDefault();
    });
    svg.addEventListener('focusin', e => {
      if (restoringFocus || pointers.size || !view) return;
      const node = e.target.closest('.net-node'), p = node && positions[node.dataset.id];
      if (p && (p.x < view.x || p.x > view.x + view.w || p.y < view.y || p.y > view.y + view.h))
        animateView({ ...view, x: p.x - view.w / 2, y: p.y - view.h / 2 });
    });
    svg.addEventListener('mouseover', e => { const n = e.target.closest('.net-node'); if (n && !pointers.size && !cameraFrame) { tip.textContent = n.dataset.tip; tip.hidden = false; } });
    svg.addEventListener('mousemove', e => { if (!tip.hidden) { tip.style.left = Math.min(e.clientX + 14, innerWidth - 300) + 'px'; tip.style.top = Math.max(8, Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8)) + 'px'; } });
    svg.addEventListener('mouseout', () => { tip.hidden = true; });
    $('agentNetLegend').addEventListener('click', e => { const b = e.target.closest('.net-key[data-role]'); if (b) focusRole(b.dataset.role); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') expand(false); });
  }

  return {
    render(state) {
      window.__agentGraphState = state; bind();
      if (pointers.size) return;
      const data = JSON.stringify([state?.run_id, state?.target, state?.tasks, state?.facts, state?.experiments, state?.findings]);
      if (data === lastData) return;
      render(state); lastData = data;
    },
    reset,
    collapse() { expand(false); },
  };
})();
