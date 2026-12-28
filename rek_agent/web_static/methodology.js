/* Read-only presentation of saved challenge records. */
const Methodology = (() => {
  const PAGE = 7, MISSING = 'Not recorded';
  let root, catalog = [], lab = null, detail = null, page = 0, selected = 0;
  let directory = false, expanded = false, requestId = 0, initialized = null;
  let pointButtons = [], steps = [], filter = '', lastRefresh = 0, pathMode = 'all';
  let listScope = 'recorded', detailsOpen = false, layoutColumns = 0, drawRequest = 0;
  const el = name => root.querySelector('#rkl-' + name);
  const pick = selector => root.querySelector(selector);
  // Redact display text before putting it in the DOM, including accessible labels.
  // The source records and API data stay intact.
  function ipParts(value) {
    const source = String(value ?? MISSING), parts = [];
    const candidates = /\[[0-9a-f.]*:[0-9a-f:.]+(?:%[0-9a-z_.~-]+)?\]|(?<![0-9a-z_])(?:[0-9a-f]*:){2,}[0-9a-f:.]*(?:%[0-9a-z_.~-]+)?(?![0-9a-z_])|(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/gi;
    let offset = 0;
    for (const match of source.matchAll(candidates)) {
      const candidate = match[0].replace(/\.+$/, '');
      let isIP = false;
      if (candidate.includes(':')) {
        const host = candidate.replace(/^\[|\]$/g, '').split('%')[0];
        try { isIP = new URL('http://[' + host + ']/').hostname.startsWith('['); } catch {}
      } else {
        isIP = candidate.split('.').every(part => Number(part) <= 255);
      }
      if (!isIP) continue;
      if (match.index > offset) parts.push({text: source.slice(offset, match.index)});
      parts.push({hidden: true, text: '[IP hidden]'});
      offset = match.index + candidate.length;
    }
    if (offset < source.length) parts.push({text: source.slice(offset)});
    return parts;
  }
  const maskedText = value => ipParts(value).map(part => part.text).join('');
  function setText(element, value) {
    if (element.tagName === 'OPTION') { element.textContent = maskedText(value); return; }
    element.replaceChildren(...ipParts(value).map(part => {
      if (!part.hidden) return document.createTextNode(part.text);
      const mark = document.createElement('span');
      mark.className = 'rk-ip-redacted'; mark.textContent = part.text;
      mark.setAttribute('role', 'img'); mark.setAttribute('aria-label', 'IP address hidden');
      mark.title = 'IP address hidden';
      return mark;
    }));
  }
  const text = (tag, value, className) => { const e = document.createElement(tag); setText(e, value); if (className) e.className = className; return e; };
  const colors = {start: 'sky', event: 'question', capture: 'sky', hypotheses: 'plan', experiments: 'question', findings: 'found', flag_observed: 'found', verification: 'ok', notes: 'plan', missing: 'question', summary: 'plan', task_result: 'plan'};
  const visibleLabs = () => catalog.filter(item => (listScope === 'all' || item.has_records) && [item.name, item.id, item.category, item.difficulty, item.kind].join(' ').toLowerCase().includes(filter.trim().toLowerCase()));
  function duration(seconds) {
    if (!Number.isFinite(seconds)) return MISSING;
    const minutes = Math.floor(seconds / 60), remainder = Math.floor(seconds % 60);
    return minutes.toString().padStart(2, '0') + ':' + remainder.toString().padStart(2, '0');
  }
  const when = step => step.timestamp ? new Date(step.timestamp * 1000).toLocaleString() : MISSING;
  function short(value, max = 100) { return value.length > max ? value.slice(0, max - 1) + '…' : value; }
  function saved() { try { return JSON.parse(localStorage.getItem('rek-methodology') || '{}'); } catch { return {}; } }
  function save() { try { localStorage.setItem('rek-methodology', JSON.stringify({key: lab?.key, attempt: detail?.attempt, selected, stepId: steps[selected]?.id, pathMode, detailsOpen, directory, page, listScope})); } catch {} }
  function theme() { root.dataset.theme = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'; }

  async function init() {
    if (root) return;
    root = document.getElementById('rek-methodology');
    if (!root) throw new Error('Methodology is missing from this console page. Restart REK and reload the console.');
    theme(); new MutationObserver(theme).observe(document.documentElement, {attributes: true, attributeFilter: ['data-theme']});
    el('refresh').onclick = () => refresh(true);
    el('switch').onclick = () => { directory = !directory; expanded = false; paint(); save(); };
    el('back').onclick = () => { if (page > 0) { page--; paintList(); save(); } };
    el('ahead').onclick = () => { if ((page + 1) * PAGE < visibleLabs().length) { page++; paintList(); save(); } };
    el('search').oninput = event => { filter = event.target.value; page = 0; paintList(); };
    el('clear-search').onclick = () => { filter = ''; el('search').value = ''; page = 0; paintList(); el('search').focus(); save(); };
    listScope = saved().listScope === 'all' ? 'all' : 'recorded';
    pathMode = saved().pathMode === 'solved' ? 'solved' : 'all';
    el('path-all').onclick = () => setPathMode('all');
    el('path-solved').onclick = () => setPathMode('solved');
    el('list-scope').value = listScope;
    el('list-scope').onchange = event => { listScope = event.target.value; page = 0; paintList(); save(); };
    el('attempt').onchange = () => openLab(lab, el('attempt').value);
    el('step-first').onclick = () => selectStep(0, true);
    el('step-last').onclick = () => { if (detail) selectStep(steps.length - 1, true); };
    el('detail-close').onclick = closeDetail;
    el('expand').onclick = () => { expanded = !expanded; paintExpanded(); };
    root.addEventListener('keydown', event => { if (event.key === 'Escape' && expanded) { expanded = false; paintExpanded(); el('expand').focus(); } });
    new ResizeObserver(scheduleDraw).observe(el('nodes'));
    window.addEventListener('resize', scheduleDraw);
    el('overview').hidden = true;
  }

  async function refresh(force = false) {
    if (!force && lastRefresh && Date.now() - lastRefresh < 15000) { scheduleDraw(); return; }
    el('refresh').disabled = true;
    el('status-message').hidden = true;
    try {
      const result = await api('/api/methodology');
      catalog = result.items || []; lastRefresh = Date.now();
      el('list-scope').options[0].textContent = `Worked labs (${result.recorded || 0})`;
      el('list-scope').options[1].textContent = `All catalog entries (${catalog.length})`;
      const state = saved();
      pick('.rk-total').replaceChildren();
      const worked = catalog.filter(item => item.has_records), solved = worked.filter(item => item.saved_solved);
      const total = text('strong', solved.length); total.append(text('small', ' / ' + worked.length));
      pick('.rk-total').append(total, text('span', 'Labs solved\nSaved status'));
      const cells = pick('.rk-cells'); cells.replaceChildren();
      cells.style.gridTemplateColumns = `repeat(${Math.max(1, worked.length)}, minmax(0, 1fr))`;
      for (const item of [...solved, ...worked.filter(item => !item.saved_solved)]) {
        const cell = text('i', '', item.saved_solved ? 'rk-completed' : 'rk-pending');
        cell.title = maskedText(`${item.name}: ${item.saved_solved ? 'Saved as solved' : 'No solve recorded'}`); cells.append(cell);
      }
      const key = pick('.rk-key'); key.replaceChildren();
      for (const [count, label, className] of [[solved.length, 'Solved in saved records', 'rk-completed'], [worked.length - solved.length, 'No solve recorded', 'rk-pending']]) {
        const part = text('span', ''); part.append(text('i', '', className), text('b', count), text('span', label)); key.append(part);
      }
      pick('.rk-breakdown').title = 'Worked labs only. Saved completion does not establish a verified path or whether REK or terminal work produced the solve.';
      el('catalog-info').textContent = `${catalog.length} saved catalog entries`;
      const chosen = catalog.find(item => item.key === (lab?.key || state.key)) || catalog.find(item => item.has_records) || catalog[0];
      if (!chosen) {
        lab = detail = null; el('single').hidden = true; el('rows').textContent = result.workspace_available ? 'No challenge records found.' : 'Challenge workspace not found. Configure REK_METHODOLOGY_WORKSPACE to use a different local folder.';
        directory = true; pick('.rk-panes').classList.add('rk-all');
        el('switch').textContent = 'All labs'; el('switch').disabled = true;
        el('range').textContent = '0 records'; return;
      }
      el('switch').disabled = false;
      directory = !!state.directory;
      page = Math.min(Math.max(0, state.page || 0), Math.max(0, Math.floor((visibleLabs().length - 1) / PAGE)));
      await openLab(chosen, detail?.attempt || state.attempt, state.stepId || state.selected, true, !!state.detailsOpen);
    } catch (error) {
      el('status-message').hidden = false;
      setText(el('status-message'), error instanceof SyntaxError
        ? 'This running console does not have the Methodology data routes. Restart REK, reload this page, then select Refresh records.'
        : 'Could not load saved records: ' + error.message + '. Select Refresh records to retry.');
    }
    finally { el('refresh').disabled = false; }
  }

  async function openLab(item, attempt = '', remembered = 0, keepDirectory = false, restoreDetails = false) {
    const version = ++requestId;
    lab = item; detail = null; steps = []; selected = 0; expanded = false; detailsOpen = false;
    if (!keepDirectory) directory = false;
    parkDetail();
    setText(el('title'), item.name); el('nodes').replaceChildren(); el('wires').replaceChildren();
    pointButtons = [];
    for (const name of ['number', 'event', 'stamp', 'next-step', 'action', 'step-count', 'step-range', 'path-status']) el(name).textContent = '';
    el('attempt').replaceChildren(text('option', 'Loading attempts…'));
    el('step-first').disabled = el('step-last').disabled = true;
    el('path-all').disabled = el('path-solved').disabled = true;
    el('captured').textContent = 'Loading saved records…'; el('warning').textContent = '';
    el('attempt').disabled = true;
    paint();
    try {
      const allowed = item.attempt_list?.some(a => a.key === attempt) ? attempt : '';
      const result = await api('/api/methodology/' + encodeURIComponent(item.key) + (allowed ? '?attempt=' + encodeURIComponent(allowed) : ''));
      if (version !== requestId) return;
      detail = result;
      el('attempt').replaceChildren();
      for (const a of result.attempts || []) { const option = text('option', a.label); option.value = a.key; el('attempt').append(option); }
      if (!result.attempts?.length) { const option = text('option', 'No attempt recorded'); option.value = ''; el('attempt').append(option); }
      el('attempt').value = result.attempt || ''; el('attempt').disabled = !result.attempts?.length;
      steps = visibleSteps();
      selected = Math.max(0, Math.min(typeof remembered === 'string' ? steps.findIndex(step => step.id === remembered) : Number.isInteger(remembered) ? remembered : 0, steps.length - 1));
      detailsOpen = restoreDetails;
      paint(); save();
      if (!keepDirectory) el('summary-head').scrollIntoView({block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'});
    } catch (error) { if (version === requestId) { setText(el('warning'), 'Could not read this attempt: ' + error.message); el('captured').textContent = MISSING; } }
  }

  function paintList() {
    const rows = visibleLabs(), start = page * PAGE; el('rows').replaceChildren();
    const filtered = !!filter.trim();
    el('clear-search').hidden = el('search-status').hidden = !filtered;
    el('search-status').textContent = filtered ? `${rows.length} of ${catalog.filter(item => listScope === 'all' || item.has_records).length} labs match your search` : '';
    for (const row of rows.slice(start, start + PAGE)) {
      const button = text('button', '', 'rk-line cursor-interaction'); button.type = 'button';
      button.setAttribute('aria-current', String(row.key === lab?.key));
      button.setAttribute('aria-label', maskedText(`${row.name}, ${row.kind} ${row.id}, difficulty ${row.difficulty}, ${row.has_records ? row.attempts + ' recorded histories' : 'Not recorded'}`));
      const name = text('span', row.name, 'rk-name'); name.append(text('small', `#${row.id} · ${row.kind}`));
      name.append(text('small', 'Difficulty: ' + row.difficulty, 'rk-sidebar-difficulty'));
      const category = text('span', row.category); category.append(text('small', String(row.difficulty)));
      button.append(name, category, text('span', row.has_records ? 'Records available' : MISSING, row.has_records ? 'rk-solved' : 'rk-dim'), text('span', String(row.attempts) + ' histories', 'rk-duration'), text('span', row.catalog_completed ? 'Completed' : MISSING, 'rk-duration'), text('span', '→'));
      button.onclick = () => openLab(row); el('rows').append(button);
    }
    if (!rows.length) el('rows').textContent = listScope === 'recorded' ? 'No matching worked labs. Select All catalog entries to include labs without records.' : 'No matching challenges.';
    el('range').textContent = rows.length ? `${start + 1}–${Math.min(start + PAGE, rows.length)} of ${rows.length}` : '0 matches';
    el('back').disabled = page === 0; el('ahead').disabled = (page + 1) * PAGE >= rows.length;
  }

  function paint() {
    el('switch').textContent = directory ? 'Back to challenge' : 'All labs';
    el('switch').setAttribute('aria-expanded', String(directory));
    el('single').hidden = directory; pick('.rk-panes').classList.toggle('rk-all', directory);
    paintList();
    if (!lab) return;
    setText(el('title'), lab.name);
    el('meta').replaceChildren(...['#' + lab.id, lab.category, 'Difficulty: ' + lab.difficulty, lab.kind].map(value => text('span', String(value))));
    const accepted = detail?.steps.some(step => step.kind === 'verification' && step.outcome === 'Accepted by the platform');
    el('status').textContent = accepted ? 'Verification recorded' : lab.catalog_completed ? 'Catalog: completed' : 'Verification not recorded';
    el('status').classList.toggle('rk-open', !accepted);
    el('time').textContent = MISSING; el('time-label').textContent = 'Full solve time';
    if (detail) {
      const verified = detail.steps.find(step => step.kind === 'verification' && step.outcome === 'Accepted by the platform' && step.timestamp);
      if (verified && detail.started && verified.timestamp >= detail.started) {
        el('time').textContent = duration(verified.timestamp - detail.started); el('time-label').textContent = 'Recorded attempt';
      }
      const displayed = detail.steps.filter(step => step.kind !== 'hypotheses'), gaps = displayed.filter(step => !step.source).length;
      el('step-count').textContent = `${displayed.length - gaps} recorded steps · ${gaps} ${gaps === 1 ? 'gap' : 'gaps'}`;
      setText(el('warning'), (detail.warnings || []).join('\n'));
      if (!pointButtons.length) paintSteps();
      else scheduleDraw();
    }
    el('note').textContent = 'Arrows show record order. Missing details are marked Not recorded.';
    paintExpanded();
  }

  function visibleSteps() {
    if (!detail) return [];
    if (pathMode !== 'solved') return detail.steps.filter(step => step.kind !== 'hypotheses');
    const ids = new Set(detail.solved_path?.step_ids || []);
    return detail.steps.filter(step => ids.has(step.id) && step.kind !== 'hypotheses');
  }

  function setPathMode(mode) {
    if (!detail) return;
    const previous = steps[selected]?.id;
    pathMode = mode; steps = visibleSteps();
    const match = steps.findIndex(step => step.id === previous);
    selected = Math.max(0, match);
    if (match < 0) detailsOpen = false;
    paintSteps(); save();
  }

  function paintSteps() {
    if (!detail) return;
    parkDetail();
    pointButtons = []; el('nodes').replaceChildren();
    const fragment = document.createDocumentFragment();
    for (const [index, step] of steps.entries()) {
      const number = index + 1;
      const button = text('button', '', 'rk-point cursor-interaction'); button.type = 'button';
      button.title = maskedText(step.title);
      button.style.setProperty('--node', 'var(--' + (colors[step.kind] || 'sky') + ')');
      button.setAttribute('aria-controls', 'rkl-detail');
      button.setAttribute('aria-pressed', String(detailsOpen && index === selected));
      button.setAttribute('aria-expanded', String(detailsOpen && index === selected));
      button.setAttribute('aria-label', maskedText(`Step ${number}: ${step.title}. ${when(step)}`));
      const time = text('time', step.elapsed_seconds == null ? step.timestamp ? new Date(step.timestamp * 1000).toLocaleTimeString() : MISSING : '+' + duration(step.elapsed_seconds));
      if (step.timestamp) time.dateTime = new Date(step.timestamp * 1000).toISOString();
      button.append(time, text('span', number, 'rk-ball'), text('strong', step.title), text('small', step.story?.badge || (step.source ? 'Recorded' : MISSING)));
      if (String(number).length > 3) button.querySelector('.rk-ball').style.fontSize = '12px';
      button.onclick = () => selectStep(index);
      button.onkeydown = event => {
        const move = {ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1}[event.key];
        if (!move && event.key !== 'Home' && event.key !== 'End') return;
        event.preventDefault();
        selectStep(event.key === 'Home' ? 0 : event.key === 'End' ? steps.length - 1 : Math.min(steps.length - 1, Math.max(0, index + move)), true);
      };
      pointButtons.push(button); fragment.append(button);
    }
    el('nodes').append(fragment);
    el('step-range').textContent = pathMode === 'solved'
      ? `${steps.filter(step => step.source).length} recorded ${steps.filter(step => step.source).length === 1 ? 'stage' : 'stages'} · ${steps.filter(step => !step.source).length} ${steps.filter(step => !step.source).length === 1 ? 'gap' : 'gaps'}`
      : `All ${steps.length} steps · Scroll to explore · Select a step for details`;
    el('path-status').hidden = pathMode !== 'solved';
    setText(el('path-status'), pathMode === 'solved'
      ? `${detail.solved_path?.status || 'Path not recorded'}. ${detail.solved_path?.description || MISSING}` : '');
    el('path-all').disabled = false; el('path-solved').disabled = !detail.solved_path;
    el('path-all').setAttribute('aria-pressed', String(pathMode === 'all'));
    el('path-solved').setAttribute('aria-pressed', String(pathMode === 'solved'));
    el('nodes').setAttribute('aria-label', pathMode === 'solved' ? 'Recorded milestones, in display order' : 'Recorded events, in time order');
    el('step-first').disabled = el('step-last').disabled = !steps.length;
    placeDetail(); paintDetail(); scheduleDraw();
  }

  function selectStep(index, reveal = false) {
    if (!steps[index]) return;
    const button = pointButtons[index], before = button.getBoundingClientRect();
    pointButtons[selected]?.setAttribute('aria-pressed', 'false');
    pointButtons[selected]?.setAttribute('aria-expanded', 'false');
    selected = index; detailsOpen = true;
    button.setAttribute('aria-pressed', 'true'); button.setAttribute('aria-expanded', 'true');
    placeDetail(); paintDetail();
    // Keep a clicked node under the pointer when the preceding inspector moves.
    if (!reveal && before.top >= 0 && before.bottom <= window.innerHeight) {
      window.scrollBy(0, button.getBoundingClientRect().top - before.top);
    }
    if (reveal) {
      button.focus({preventScroll: true});
      button.scrollIntoView({block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'});
    }
    scheduleDraw(); save();
  }

  function parkDetail() {
    const panel = el('detail'), host = el('detail-host');
    if (panel && panel.parentElement !== host) host.append(panel);
  }

  function placeDetail() {
    const columns = Number(getComputedStyle(el('nodes')).getPropertyValue('--journey-columns')) || 3;
    layoutColumns = columns;
    const selectedRow = Math.floor(selected / columns);
    for (const [index, button] of pointButtons.entries()) {
      const row = Math.floor(index / columns);
      button.style.setProperty('--step-row', row + 1 + (detailsOpen && row > selectedRow ? 1 : 0));
      button.style.setProperty('--step-column', row % 2 ? columns - index % columns : index % columns + 1);
    }
    if (!detailsOpen) { parkDetail(); return; }
    const panel = el('detail'), next = pointButtons[(selectedRow + 1) * columns] || null;
    panel.style.setProperty('--detail-row', selectedRow + 2);
    if (panel.parentElement !== el('nodes') || panel.nextElementSibling !== next) el('nodes').insertBefore(panel, next);
  }

  function closeDetail() {
    detailsOpen = false;
    const button = pointButtons[selected];
    button?.setAttribute('aria-pressed', 'false'); button?.setAttribute('aria-expanded', 'false');
    placeDetail(); button?.focus({preventScroll: true}); scheduleDraw(); save();
  }

  function paintDetail() {
    const step = steps[selected]; if (!step) return;
    el('detail').style.setProperty('--node', 'var(--' + (colors[step.kind] || 'sky') + ')');
    const number = selected + 1;
    el('number').textContent = number; setText(el('event'), step.title);
    el('number').style.fontSize = String(number).length > 3 ? '9px' : '';
    el('detail').setAttribute('aria-label', maskedText(`Step ${number}: ${step.title}`));
    el('stamp').textContent = when(step);
    const story = step.story || {};
    setText(el('action'), story.action || MISSING);
    setText(el('captured'), story.result || MISSING);
    setText(el('next-step'), story.next || MISSING);
  }

  function scheduleDraw() {
    if (!drawRequest) drawRequest = requestAnimationFrame(() => { drawRequest = 0; drawEdges(); });
  }

  function drawEdges() {
    if (!root || directory || pointButtons.length < 2) { if (root) el('wires').replaceChildren(); return; }
    if (layoutColumns !== (Number(getComputedStyle(el('nodes')).getPropertyValue('--journey-columns')) || 3)) placeDetail();
    const svg = el('wires'), bounds = svg.getBoundingClientRect(); if (!bounds.width || !bounds.height) return;
    const points = pointButtons.map(button => { const box = button.querySelector('.rk-ball').getBoundingClientRect(); return {x: box.left - bounds.left + box.width / 2, y: box.top - bounds.top + box.height / 2, r: box.width / 2 + 9}; });
    const vertical = layoutColumns === 1, fragment = document.createDocumentFragment();
    for (let i = 1; i < points.length; i++) {
      const a = points[i - 1], b = points[i]; let d;
      if (vertical) d = `M${a.x} ${a.y + a.r - 2}V${b.y - b.r + 2}m-4 -5l4 5 4 -5`;
      else if (i % layoutColumns === 0) {
        const side = a.x > bounds.width / 2 ? 1 : -1, rail = side > 0 ? bounds.width - 14 : 14;
        d = `M${a.x + side * a.r} ${a.y}H${rail - side * 12}q${side * 12} 0 ${side * 12} 12V${b.y - 12}q0 12 ${-side * 12} 12H${b.x + side * b.r}m${side * 7} -5l${-side * 7} 5 ${side * 7} 5`;
      }
      else { const dir = Math.sign(b.x - a.x); d = `M${a.x + dir * a.r} ${a.y}L${b.x - dir * b.r} ${b.y}m${-7 * dir} -5l${7 * dir} 5 ${-7 * dir} 5`; }
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path'); path.setAttribute('d', d);
      path.setAttribute('class', 'rk-wire' + (detailsOpen && i === selected ? ' rk-arrival' : '')); fragment.append(path);
    }
    svg.replaceChildren(fragment);
  }

  function paintExpanded() {
    root.dataset.expanded = expanded && !directory ? 'yes' : 'no';
    el('expand').textContent = expanded ? 'Back to labs' : 'Expand'; el('expand').setAttribute('aria-expanded', String(expanded));
    scheduleDraw();
  }

  return { async load() {
    try { if (!initialized) initialized = init().catch(error => { initialized = null; throw error; }); await initialized; await refresh(); }
    catch (error) { document.getElementById('methodologyContent').textContent = error.message; }
  }};
})();
