/* Overview: metrics, research flow map, activity and HTTP traffic.
   Every mark is derived from run state; nothing here is decorative data. */
const Flow = (() => {
  const OUTCOMES = {
    clear: { label: 'No finding' },
    active: { label: 'Active' },
    finding: { label: 'Finding' },
    failed: { label: 'Not finished' },
  };
  const ORDER = Object.keys(OUTCOMES);
  const ACRONYMS = { xss: 'XSS', cors: 'CORS', api: 'API', js: 'JS', web: 'Web', ssrf: 'SSRF' };
  const ICONS = [
    [/map|discovery/, 'map'], [/authoriz|auth/, 'key'], [/redirect/, 'redirect'], [/xss|js-/, 'code'],
    [/injection/, 'database'], [/cors|takeover/, 'globe'], [/config/, 'sliders'],
    [/evidence|valid|skeptic/, 'shield'], [/report/, 'doc'],
  ];
  const BARS = 18;
  const MAX_CARDS = 18;
  let last = null, selected = null, signature = '';
  let goalEdit = null, goalRun = '', goalHtml = '';

  const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  const now = () => Date.now() / 1000;
  const runEnd = state => (state.done ? state.updated : Math.max(now(), state.updated || 0));

  function roleName(role) {
    const words = String(role || 'worker').split('-').map(word => ACRONYMS[word] || word);
    words[0] = words[0][0].toUpperCase() + words[0].slice(1);
    return words.join(' ');
  }
  function parse(text) {
    try { const value = JSON.parse(text || '{}'); return value && typeof value === 'object' ? value : {}; } catch { return {}; }
  }
  function objective(task) {
    const goal = parse(task.goal);
    let where = goal.url || goal.domain || goal.host || '';
    try { const url = new URL(where); where = url.pathname === '/' ? url.host : url.pathname; } catch {}
    if (goal.parameter) return `${goal.parameter} · ${where}`;
    return where || goal.objective || String(task.skill || '').replaceAll('-', ' ');
  }
  function duration(seconds) {
    const value = Math.max(0, seconds || 0);
    if (value < 60) return `${value.toFixed(1)}s`;
    const whole = Math.round(value);
    if (whole < 3600) return `${Math.floor(whole / 60)}m ${whole % 60}s`;
    return `${Math.floor(whole / 3600)}h ${Math.floor(whole % 3600 / 60)}m`;
  }
  function elapsed(seconds) {
    const whole = Math.max(0, Math.floor(seconds || 0));
    const parts = [Math.floor(whole / 60) % 60, whole % 60].map(part => String(part).padStart(2, '0'));
    if (whole >= 3600) parts.unshift(String(Math.floor(whole / 3600)));
    return parts.join(':');
  }

  /* Task model shared by the map, activity list and the Agents table. */
  function model(state) {
    const found = {};
    for (const finding of state.findings || []) {
      if (finding.status !== 'rejected') (found[finding.task_id] ||= []).push(finding);
    }
    const requests = {};
    for (const [taskId, time] of state.activity || []) (requests[taskId] ||= []).push(time);
    /* An agent record is created when a worker claims the task, so it marks the real start. */
    const started = Object.fromEntries((state.agents || []).map(agent => [agent.id, agent.created]));
    return (state.tasks || []).map((task, index) => {
      const findings = found[task.id] || [];
      let outcome = 'active';
      const ended = ['completed', 'limited', 'failed', 'cancelled'].includes(task.status);
      /* Stopping a run leaves its waiting tasks marked queued; they will not run. */
      const abandoned = state.done && !ended;
      if (abandoned || ['failed', 'cancelled'].includes(task.status)) outcome = 'failed';
      else if (findings.length) outcome = 'finding';
      else if (['completed', 'limited'].includes(task.status)) outcome = 'clear';
      return {
        ...task, outcome, findings,
        statusText: abandoned ? 'not run' : ['active', 'failed'].includes(outcome) ? task.status : OUTCOMES[outcome].label, code: 'T' + String(index + 1).padStart(2, '0'),
        label: objective(task), requests: requests[task.id] || [],
        start: started[task.agent_id] || task.created,
        end: outcome === 'active' ? runEnd(state) : task.updated,
      };
    });
  }

  function histogram(times, start, end, count) {
    const buckets = Array(count).fill(0);
    const span = Math.max(end - start, 0.001);
    for (const time of times) {
      if (time < start - 1 || time > end + 1) continue;
      buckets[Math.min(count - 1, Math.max(0, Math.floor((time - start) / span * count)))]++;
    }
    return buckets;
  }
  function sparkline(tasks, state, test) {
    const start = state.created, span = Math.max(runEnd(state) - start, 0.001), steps = 24;
    const values = Array.from({ length: steps + 1 }, (_, i) => tasks.filter(task => test(task, start + span * i / steps)).length);
    const max = Math.max(...values);
    if (!max) return '';
    const points = values.map((value, i) => `${(2 + i * 96 / steps).toFixed(1)},${(26 - value / max * 22).toFixed(1)}`);
    return `<svg class="spark" viewBox="0 0 104 30" aria-hidden="true"><polygon points="2,28 ${points.join(' ')} 98,28"/><polyline points="${points.join(' ')}"/><circle cx="98" cy="${points.at(-1).split(',')[1]}" r="2.5"/></svg>`;
  }

  function renderMetrics(state, tasks) {
    const by = outcome => tasks.filter(task => task.outcome === outcome);
    const finished = outcome => (task, time) => task.outcome === outcome && task.updated <= time + 0.001;
    const open = (task, time) => task.created <= time && (task.outcome === 'active' || task.updated > time);
    const findings = (state.findings || []).filter(item => !['rejected', 'duplicate'].includes(item.status));
    const review = findings.filter(item => ['candidate', 'needs_review'].includes(item.status)).length;
    const cells = [
      ['', 'layers', 'Tasks', tasks.length, plural(state.summary?.assets || 0, 'asset'), ''],
      ['clear', 'clear', 'No finding', by('clear').length, '', sparkline(tasks, state, finished('clear'))],
      ['active', 'active', 'Active', by('active').length, '', sparkline(tasks, state, open)],
      ['finding', 'finding', 'Findings', findings.length, review ? `${review} to review` : 'all reviewed', ''],
      ['failed', 'failed', 'Not finished', by('failed').length, '', sparkline(tasks, state, finished('failed'))],
      ['', 'timer', 'Elapsed', `<span id="elapsed">${elapsed(runEnd(state) - state.created)}</span>`, '', ''],
    ];
    if (!findings.length) cells[3][4] = '';
    $('metrics').innerHTML = cells.map(([tone, glyph, label, value, note, spark]) =>
      `<div class="metric ${tone}"><span class="metric-label">${icon(glyph)}${label}</span><div><b>${value}</b>${note ? `<span class="meta">${esc(note)}</span>` : ''}${spark}</div></div>`).join('');
  }

  function roleSummary(tasks) {
    const count = outcome => tasks.filter(task => task.outcome === outcome).length;
    if (count('active')) return ['active', `${count('active')} active`];
    if (count('finding')) return ['finding', plural(tasks.reduce((sum, task) => sum + task.findings.length, 0), 'finding')];
    if (count('failed')) return ['failed', `${count('failed')} not finished`];
    return ['clear', 'No finding'];
  }

  function card(task) {
    const buckets = histogram(task.requests, task.start, task.end, BARS);
    const max = Math.max(1, ...buckets);
    const bars = buckets.map((value, i) => {
      const height = value ? 8 + value / max * 20 : 2;
      return `<rect x="${i * 6}" y="${30 - height}" width="4" height="${height}" rx="1"${value ? '' : ' class="none"'}/>`;
    }).join('');
    const title = `${roleName(task.role)}: ${task.label}\n${task.statusText}, ran for ${duration(task.end - task.start)}, ${plural(task.requests.length, 'request')}`;
    return `<button class="task-card ${task.outcome}${selected && task.role !== selected ? ' dim' : ''}${task.role === selected ? ' on' : ''}" data-task="${esc(task.id)}" title="${esc(title)}" aria-label="${esc(task.code + ' ' + title)}">
      <span class="card-top"><span class="code">${task.code}</span><span class="card-label">${esc(task.label)}</span>${icon(task.outcome)}</span>
      <span class="card-bottom"><b>${task.status === 'queued' ? task.statusText : duration(task.end - task.start)}</b><svg viewBox="0 0 106 30" preserveAspectRatio="none" aria-hidden="true">${bars}</svg></span></button>`;
  }

  /* Goals are the run's research direction, one per line. */
  const goalList = state => String(state?.research_direction || '').split('\n').map(line => line.trim()).filter(Boolean);
  function renderGoals(state) {
    if (goalRun !== state.run_id) { goalRun = state.run_id; goalEdit = null; }
    const goals = goalList(state), editable = state.research_direction !== undefined;
    const box = (title, text) => `<span class="role-icon">${icon('target')}</span><span class="role-text"><b>${title}</b><span class="goal-text">${esc(text)}</span></span>`;
    const editor = index => `<form class="role goal goal-editor" data-goal-form><label for="goalText">${index < goals.length ? 'Edit goal' : 'New goal'}</label><textarea id="goalText" rows="3" maxlength="4000" placeholder="Prioritize SSO redirect validation">${esc(goals[index] || '')}</textarea><div class="goal-actions"><button class="primary">Save goal</button><button type="button" data-goal-cancel>Cancel</button>${index < goals.length ? '<button type="button" class="danger" data-goal-remove>Remove</button>' : ''}</div><p id="goalError" class="meta" role="alert"></p></form>`;
    const stopped = state.done && state.status === 'cancelled';
    const note = stopped ? 'This run was stopped. Goals cannot change it.'
      : state.done ? 'Saving a new or changed goal queues scoped research tasks and resumes this session automatically.'
      : 'Saving a goal queues scoped research tasks (JS/source-map analysis, observed-parameter checks and API differentials) that run alongside current work.';
    const customInner = goals.map((goal, index) => goalEdit === index ? editor(index) : `<button class="role goal" data-goal="${index}" title="${esc(goal)}"${stopped ? ' disabled' : ''}>${box('Custom goal', goal)}</button>`).join('')
      + (goalEdit === goals.length ? editor(goals.length) : editable && !stopped ? `<button class="role more" data-goal="${goals.length}">${icon('plus')}Add goal</button>` : '')
      + (goals.length || goalEdit !== null ? `<p class="meta goal-note">${note}</p>` : '');
    const html = `<div class="role goal">${box('Main goal', 'Research ' + (state.target || 'the target'))}</div>`
      + (goals.length || goalEdit !== null ? `<details class="custom-goals-details"${goalEdit !== null ? ' open' : ''}><summary>Custom goals (${goals.length})</summary><div class="custom-goals-body">${customInner}</div></details>` : '');
    /* Leave the boxes alone while someone is typing, and when nothing changed. */
    if (html === goalHtml || (goalEdit !== null && $('goalText') && goalHtml.includes('data-goal-form'))) return;
    goalHtml = html;
    $('flowGoals').innerHTML = html;
  }
  function editGoal(index) {
    goalEdit = index;
    goalHtml = '';
    renderGoals(last);
    drawWires(model(last));
    if (index !== null) $('goalText')?.focus();
    else $('flowGoals').querySelector('.more')?.focus({ preventScroll: true });
  }
  async function saveGoal(text) {
    const goals = goalList(last), run = last.run_id, clean = text.replace(/\s+/g, ' ').trim();
    if (text && !clean) { $('goalError').textContent = 'Enter a goal first.'; return; }
    goals.splice(goalEdit, 1, ...(clean ? [clean] : []));
    const buttons = $('flowGoals').querySelectorAll('.goal-actions button');
    buttons.forEach(button => { button.disabled = true; });
    try {
      const saved = await api(`/api/agent/${run}/goals`, { method: 'POST', body: JSON.stringify({ goals: goals.join('\n') }) });
      if (last?.run_id !== run) return;
      last.research_direction = saved.research_direction;
      if (saved.resumed || saved.running) last.done = false;
      editGoal(null);
      if (typeof notify === 'function') {
        notify(saved.queued
          ? `Queued ${saved.queued} scoped research task${saved.queued === 1 ? '' : 's'} for your goal${saved.running || saved.resumed ? ' — research is running' : ''}.`
          : 'Goal saved. Matching tasks were already queued or this direction was cleared.');
      }
      if (typeof refresh === 'function') setTimeout(() => refresh(), 300);
    } catch (error) {
      if ($('goalError')) $('goalError').textContent = error.message;
      buttons.forEach(button => { button.disabled = false; });
    }
  }
  /* Bracket down the left edge, from the goal boxes to everything they drive. */
  function spine(from, to) {
    if (!from.length || !to.length) return '';
    const x = 5, all = [...from, ...to];
    return `<path class="spine" d="M${x} ${from[0].y}V${to.at(-1).y}${all.map(point => `M${x} ${point.y}H${point.left}`).join('')}"/>`;
  }

  function renderMap(tasks) {
    const roles = [...new Set(tasks.map(task => task.role))];
    if (selected && !roles.includes(selected)) selected = null;
    $('flowLegend').innerHTML = ORDER.filter(key => key !== 'failed' || tasks.some(task => task.outcome === key))
      .map(key => `<span class="${key}">${icon(key)}${OUTCOMES[key].label}</span>`).join('');
    $('flowRoles').innerHTML = roles.map(role => {
      const own = tasks.filter(task => task.role === role);
      const [tone, text] = roleSummary(own);
      const glyph = (ICONS.find(([pattern]) => pattern.test(role)) || [0, 'agent'])[1];
      return `<button class="role ${tone}${selected && role !== selected ? ' dim' : ''}${role === selected ? ' on' : ''}" data-role="${esc(role)}" aria-pressed="${role === selected}"><span class="role-icon">${icon(glyph)}</span><span class="role-text"><b>${esc(roleName(role))}</b><span class="meta">${plural(own.length, 'task')} <em>${text}</em></span></span></button>`;
    }).join('') || '<p class="muted">Waiting for the first agent…</p>';

    $('flowTasks').innerHTML = ORDER.map(key => {
      let group = tasks.filter(task => task.outcome === key);
      if (!group.length) return '';
      const total = group.length;
      if (total > MAX_CARDS) {
        /* Large runs: keep the selected role first, then the most recent work. */
        const keep = new Set([...group].sort((a, b) => (b.role === selected) - (a.role === selected) || b.updated - a.updated).slice(0, MAX_CARDS - 1));
        group = group.filter(task => keep.has(task));
      }
      const more = total > group.length ? `<button class="task-card more" data-more>+${total - group.length} more<span class="meta">Open all tasks</span></button>` : '';
      return `<div class="task-group ${key}" data-group="${key}" role="group" aria-label="${OUTCOMES[key].label}">${group.map(card).join('')}${more}</div>`;
    }).join('');
    drawWires(tasks);
  }

  function drawWires(tasks) {
    const map = $('flowMap'), svg = $('flowWires');
    const box = map.getBoundingClientRect();
    if (!box.width || getComputedStyle(svg).display === 'none') { svg.innerHTML = ''; return; }
    svg.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
    const origin = {};
    map.querySelectorAll('[data-role]').forEach(node => {
      const rect = node.getBoundingClientRect();
      origin[node.dataset.role] = { x: rect.right - box.left, y: rect.top + rect.height / 2 - box.top, tone: node.classList[1] };
    });
    const strands = [], lines = [], rails = [], dots = [];
    const place = node => { const rect = node.getBoundingClientRect(); return { left: rect.left - box.left, y: rect.top + rect.height / 2 - box.top }; };
    const visBox = el => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
    lines.push(spine([...$('flowGoals').querySelectorAll('.goal')].filter(visBox).map(place), [...$('flowRoles').querySelectorAll('.role')].filter(visBox).map(place)));
    map.querySelectorAll('[data-group]').forEach(group => {
      const key = group.dataset.group, rect = group.getBoundingClientRect();
      const x = rect.left - box.left - 16, top = rect.top - box.top + 2, height = rect.height - 4;
      rails.push(`<path class="rail ${key}" d="M${x} ${top}v${height}"/>`);
      const members = tasks.filter(task => task.outcome === key);
      members.forEach((task, index) => {
        const from = origin[task.role];
        if (!from) return;
        const y = top + height * (index + 0.5) / members.length;
        const state = selected ? (task.role === selected ? ' on' : ' dim') : '';
        const curve = (a, b) => `M${from.x} ${from.y + a * 0.15}C${from.x + (x - from.x) * 0.45} ${from.y + a} ${from.x + (x - from.x) * 0.55} ${y + b} ${x} ${y + b * 0.3}`;
        for (const offset of members.length > 40 ? [] : [-18, -11, -5, 5, 11, 18]) strands.push(`<path class="strand ${key}${state}" d="${curve(offset, offset * 0.8)}"/>`);
        const path = curve(0, 0);
        lines.push(`<path class="wire ${key}${state}" d="${path}"/>`);
        if (task.status === 'running') dots.push(`<circle class="pulse ${key}${state}" r="3" style="offset-path:path('${path}');animation-delay:-${(now() % 2.4).toFixed(2)}s"/>`);
        dots.push(`<circle class="pin ${key}${state}" cx="${x}" cy="${y}" r="3"/>`);
      });
    });
    for (const [role, point] of Object.entries(origin)) dots.push(`<circle class="port ${point.tone}${selected && role !== selected ? ' dim' : ''}" cx="${point.x}" cy="${point.y}" r="5"/>`);
    svg.innerHTML = strands.join('') + lines.join('') + rails.join('') + dots.join('');
  }

  function renderActivity(tasks) {
    $('activityScope').textContent = selected ? roleName(selected) : 'All agents';
    const rows = tasks.filter(task => !selected || task.role === selected).sort((a, b) => b.updated - a.updated).slice(0, 6);
    $('homeActivity').innerHTML = rows.map(task => `<button class="activity-row" data-task="${esc(task.id)}"><time>${interactionTime(task.updated)}</time><span class="code">${task.code}</span><span class="activity-title">${esc(roleName(task.role))} · ${esc(task.label)}</span><span class="state ${task.outcome}">${icon(task.outcome)}${esc(task.statusText)}</span></button>`).join('') || '<p class="muted">No tasks yet.</p>';
  }

  function renderTraffic(state) {
    const times = (state.activity || []).map(item => item[1]);
    const total = state.summary?.exchanges || times.length;
    const panel = $('trafficChart');
    if (!times.length) { panel.innerHTML = '<p class="muted">No requests captured yet.</p>'; return; }
    /* Only the newest requests are sent, so a long run starts at the first one received. */
    const start = times.length < total ? Math.min(...times) : state.created;
    const end = runEnd(state), count = 24, step = (end - start) / count;
    const buckets = histogram(times, start, end, count), max = Math.max(...buckets);
    const x = i => i * 600 / (count - 1), y = value => 112 - value / max * 100;
    const points = buckets.map((value, i) => `${x(i).toFixed(1)},${y(value).toFixed(1)}`).join(' ');
    panel.innerHTML = `<div class="hero"><b>${total.toLocaleString()}</b><span class="meta">${total === 1 ? 'request' : 'requests'} · peak ${max} per ${duration(step)}</span></div>
      <svg viewBox="0 0 600 116" preserveAspectRatio="none" role="img" aria-label="${plural(total, 'request')} over the run, peaking at ${max} per ${duration(step)}">
        <defs><linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".22"/><stop offset="1" stop-color="var(--accent)" stop-opacity=".02"/></linearGradient></defs>
        ${[12, 62, 112].map(line => `<path class="gridline" d="M0 ${line}h600"/>`).join('')}
        <polygon fill="url(#trafficFill)" points="0,112 ${points} 600,112"/><polyline class="trend" points="${points}"/><path id="crosshair" class="crosshair" d="M0 8v104" visibility="hidden"/></svg>
      <div class="axis">${[0, 0.5, 1].map(part => `<span>${interactionTime(start + (end - start) * part)}</span>`).join('')}</div>`;
    const chart = panel.querySelector('svg'), tip = $('chartTip');
    chart.onpointermove = event => {
      const rect = chart.getBoundingClientRect();
      const i = Math.min(count - 1, Math.max(0, Math.round((event.clientX - rect.left) / rect.width * (count - 1))));
      const cross = $('crosshair');
      cross.setAttribute('transform', `translate(${x(i)} 0)`);
      cross.setAttribute('visibility', 'visible');
      tip.textContent = `${interactionTime(start + step * i)}  ${plural(buckets[i], 'request')}`;
      tip.hidden = false;
      tip.style.left = `${Math.min(innerWidth - tip.offsetWidth - 8, event.clientX + 12)}px`;
      tip.style.top = `${rect.top - 8}px`;
    };
    chart.onpointerleave = () => { tip.hidden = true; $('crosshair')?.setAttribute('visibility', 'hidden'); };
  }

  function render(state, force = false) {
    last = state;
    $('homeEmpty').hidden = !!state;
    $('homeLive').hidden = !state;
    if (!state) { signature = ''; $('flowHint').textContent = ''; return; }
    if (currentView !== 'home') return;
    const tasks = model(state);
    const next = JSON.stringify([state.run_id, selected, state.done, state.status, state.research_direction, state.summary, tasks.map(task => [task.id, task.status, task.updated, task.outcome]), (state.activity || []).length, (state.findings || []).map(item => item.status)]);
    const live = tasks.some(task => task.status === 'running');
    if (!force && next === signature && !live) return;
    /* Rebuilding replaces the focused element, so put keyboard focus back. */
    const active = document.activeElement?.closest?.('#homeLive [data-role], #homeLive [data-task]');
    const area = active?.parentElement.closest('[id]')?.id;
    const key = active && (active.dataset.role ? `[data-role="${CSS.escape(active.dataset.role)}"]` : `[data-task="${CSS.escape(active.dataset.task)}"]`);
    signature = next;
    renderMetrics(state, tasks);
    renderGoals(state);
    renderMap(tasks);
    renderActivity(tasks);
    renderTraffic(state);
    $('flowHint').textContent = selected ? `Select ${roleName(selected)} again to see all tasks` : 'Select an agent to trace its tasks';
    if (key) $(area)?.querySelector(key)?.focus({ preventScroll: true });
  }

  function openTask(id) {
    const task = model(last || {}).find(item => item.id === id);
    if (!task) return;
    if (task.findings.length) { showView('findings'); selectFinding(task.findings[0].id); return; }
    showView('overview');
    selectTask(id);
  }
  function start() {
    $('view-home').addEventListener('click', event => {
      const goal = event.target.closest('[data-goal]');
      if (goal) { editGoal(Number(goal.dataset.goal)); return; }
      if (event.target.closest('[data-goal-cancel]')) { editGoal(null); return; }
      if (event.target.closest('[data-goal-remove]')) { saveGoal(''); return; }
      const role = event.target.closest('[data-role]'), task = event.target.closest('[data-task]');
      if (role) { selected = selected === role.dataset.role ? null : role.dataset.role; render(last, true); }
      else if (task) openTask(task.dataset.task);
      else if (event.target.closest('[data-more]')) showView('overview');
    });
    $('flowGoals').addEventListener('submit', event => { event.preventDefault(); saveGoal($('goalText').value || ' '); });
    $('flowGoals').addEventListener('keydown', event => {
      if (event.target.id !== 'goalText') return;
      if (event.key === 'Escape') editGoal(null);
      else if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); event.target.form.requestSubmit(); }
    });
    new ResizeObserver(() => { if (last && currentView === 'home') drawWires(model(last)); }).observe($('flowMap'));
    setInterval(() => { if (last && !last.done && $('elapsed')) $('elapsed').textContent = elapsed(runEnd(last) - last.created); }, 1000);
  }
  return { render, model, start, spine, roleName, icon, duration, parse };
})();
