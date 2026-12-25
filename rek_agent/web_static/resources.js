/* Resource graph: hosts on the left, linked to what was collected, what is planned and what is missing. */
const Resources = (() => {
  const GROUPS = {
    planned: ['active', 'Planned'], finding: ['finding', 'Findings'],
    collected: ['clear', 'Collected'], gap: ['failed', 'Not covered'],
  };
  const NOTES = { hosts: 'contacted', routes: 'tested', findings: 'reviewed' };
  const PAGE = 40; /* Boxes or rows added each time a list is scrolled to its end. */
  let data = null, host = '', picked = '', run = '', shown = '', loading = false, fetched = 0, wanted = 0;
  let hostLimit = PAGE, rowLimit = PAGE, full = '', listed = '', reveal = false;

  const label = node => node.key.startsWith('task:') ? Flow.roleName(node.label)
    : node.key.startsWith('question:') ? Flow.roleName(node.label.replace(/ questions$/, '')) + ' questions' : node.label;
  const count = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
  function current() {
    const nodes = data.nodes.filter(node => node.total);
    return nodes.find(node => node.key === picked) || nodes.find(node => node.group === 'planned')
      || nodes.find(node => node.key === 'routes') || nodes[0];
  }
  function statusText(node) {
    if (NOTES[node.key]) return `${node.done.toLocaleString()} ${NOTES[node.key]}`;
    const parts = Object.entries(node.statuses);
    return parts.length < 3 ? parts.map(([name, n]) => parts.length === 1 ? name : `${n} ${name}`).join(' · ') : `${parts.length} sources`;
  }

  async function load(force = false) {
    if (!runId || currentView !== 'resources') return;
    if (run !== runId) { run = runId; data = null; host = picked = shown = full = ''; hostLimit = PAGE; $('resourceHosts').scrollTop = 0; force = true; }
    if (!force && (loading || Date.now() - fetched < 4000)) return;
    const ticket = ++wanted;
    loading = true;
    try {
      const next = await api(`/api/agent/${run}/resources?${new URLSearchParams({ host, full })}`);
      if (ticket !== wanted) return; /* A newer selection is already on its way. */
      data = next;
      fetched = Date.now();
      render();
    } catch (error) { if (ticket === wanted) notify(error.message); }
    finally { if (ticket === wanted) loading = false; }
  }

  function hostBox(item) {
    const tone = item.findings ? 'finding' : item.planned ? 'active' : item.requests ? 'clear' : 'failed';
    const note = item.findings ? count(item.findings, 'finding') : item.planned ? `${item.planned} planned` : item.requests ? count(item.requests, 'request') : 'not contacted';
    return `<button class="role ${tone}${host && host !== item.name ? ' dim' : ''}${host === item.name ? ' on' : ''}" data-host="${esc(item.name)}" aria-pressed="${host === item.name}" title="${esc(item.name)}"><span class="role-icon">${Flow.icon('globe')}</span><span class="role-text"><b>${esc(item.name)}</b><span class="meta">${count(item.routes, 'route')} <em>${note}</em></span></span></button>`;
  }
  function card(node, open) {
    const tone = GROUPS[node.group][0];
    const bar = NOTES[node.key] && node.total ? `<span class="meter"><i style="width:${node.done / node.total * 100}%"></i></span>` : '';
    return `<button class="task-card resource ${tone}${node === open ? ' on' : ''}" data-node="${esc(node.key)}" aria-pressed="${node === open}"><span class="card-top"><span class="card-label">${esc(label(node))}</span>${Flow.icon(tone)}</span><span class="card-bottom"><b>${node.total.toLocaleString()}</b><span class="meta">${esc(statusText(node))}</span></span>${bar}</button>`;
  }

  function render() {
    if (!data) return;
    const text = JSON.stringify([data, picked, hostLimit, rowLimit]);
    if (text === shown) return;
    shown = text;
    /* Rebuilding replaces the focused element, so put keyboard focus back. */
    const active = document.activeElement?.closest?.('#view-resources [data-host], #view-resources [data-node]');
    const key = active && (active.dataset.node ? `[data-node="${CSS.escape(active.dataset.node)}"]` : `[data-host="${CSS.escape(active.dataset.host)}"]`);
    const open = current();
    if (reveal) hostLimit = Math.max(hostLimit, data.hosts.findIndex(item => item.name === host) + 1);
    const list = $('resourceHosts'), { scrollTop, scrollLeft } = list;
    $('resourceTarget').innerHTML = `<div class="role goal"><span class="role-icon">${Flow.icon('target')}</span><span class="role-text"><b>${esc(latestState?.target || run)}</b><span class="meta">${count(data.hosts.length, 'host')}</span></span></div>`;
    list.innerHTML = data.hosts.slice(0, hostLimit).map(hostBox).join('') || '<p class="muted">No hosts found yet.</p>';
    list.scrollTop = scrollTop;
    list.scrollLeft = scrollLeft;
    if (reveal) list.querySelector('.on')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    reveal = false;
    $('resourceNodes').innerHTML = Object.entries(GROUPS).map(([group, [tone, title]]) => {
      const nodes = data.nodes.filter(node => node.group === group && node.total);
      if (!nodes.length && group !== 'planned') return '';
      const empty = `<p class="muted">${host ? 'Nothing is waiting for this host.' : data.ended ? 'This run has ended. No work is waiting.' : 'No work is queued right now.'}</p>`;
      return `<div class="task-group ${tone}" data-group="${group}" role="group" aria-label="${title}"><h3>${title}</h3>${nodes.map(node => card(node, open)).join('') || empty}</div>`;
    }).join('');
    $('resourceScope').innerHTML = host ? `<span class="meta">${esc(host)}</span><button class="text-button" data-host="${esc(host)}">Show all hosts</button>` : '<span class="meta">Select a host to see only its data</span>';
    renderItems(open);
    drawWires(open);
    if (key) $('view-resources').querySelector(key)?.focus({ preventScroll: true });
  }

  function renderItems(node) {
    $('resourceTitle').textContent = node ? label(node) : 'Details';
    $('resourceCount').textContent = node ? node.total.toLocaleString() : '';
    if (!node) { $('resourceItems').innerHTML = '<p class="muted">Nothing collected yet.</p>'; return; }
    const tone = GROUPS[node.group][0], panel = $('resourceItems');
    const same = listed === host + '|' + node.key, top = same ? panel.scrollTop : 0;
    if (!same) { listed = host + '|' + node.key; rowLimit = PAGE; }
    $('resourceItems').innerHTML = `<table><thead><tr><th>Item</th><th>Host</th><th>Status</th></tr></thead><tbody>${node.items.slice(0, rowLimit).map(item => {
      const open = item.task ? `data-open-task="${esc(item.task)}"` : item.finding ? `data-open-finding="${esc(item.finding)}"` : node.key === 'hosts' ? `data-host="${esc(item.host)}"` : '';
      return `<tr${open ? ` class="clickable" tabindex="0" ${open}` : ''}><td>${esc(item.text)}</td><td class="code">${esc(item.host || 'whole run')}</td><td><span class="state ${item.status.startsWith('not ') ? 'failed' : tone}">${esc(item.status)}</span></td></tr>`;
    }).join('')}</tbody></table>`;
    panel.scrollTop = top;
  }

  function drawWires(open) {
    const map = $('resourceMap'), svg = $('resourceWires'), box = map.getBoundingClientRect();
    if (!box.width || getComputedStyle(svg).display === 'none') { svg.innerHTML = ''; return; }
    svg.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
    const place = node => { const rect = node.getBoundingClientRect(); return { left: rect.left - box.left, right: rect.right - box.left, y: rect.top + rect.height / 2 - box.top }; };
    const view = $('resourceHosts').getBoundingClientRect();
    /* Only hosts scrolled into view get lines. */
    const hosts = [...$('resourceHosts').querySelectorAll('.role[data-host]')].filter(element => {
      const rect = element.getBoundingClientRect(), middle = rect.top + rect.height / 2;
      return middle >= view.top && middle <= view.bottom;
    });
    const lines = [], dots = [];
    lines.push(Flow.spine([...$('resourceTarget').children].map(place), hosts.map(place)));
    $('resourceNodes').querySelectorAll('[data-group]').forEach(group => {
      const tone = GROUPS[group.dataset.group][0], rect = group.getBoundingClientRect(), x = rect.left - box.left - 16;
      const top = rect.top - box.top + 2, height = rect.height - 4;
      lines.push(`<path class="rail ${tone}" d="M${x} ${top}v${height}"/>`);
      const nodes = data.nodes.filter(node => node.group === group.dataset.group && node.total);
      nodes.forEach((node, index) => {
        const y = top + height * (index + 0.5) / nodes.length;
        /* Work that belongs to the whole run starts at the target itself. */
        if (!Object.keys(node.links).length) {
          const from = place($('resourceTarget').firstElementChild), mid = (from.right + x) / 2;
          lines.push(`<path class="wire ${tone}${picked && node === open ? ' on' : ''}" d="M${from.right} ${from.y}C${mid} ${from.y} ${mid} ${y} ${x} ${y}"/>`);
        }
        for (const element of hosts) {
          if (!node.links[element.dataset.host]) continue;
          const from = place(element), mid = (from.right + x) / 2;
          const state = host && element.dataset.host !== host ? ' dim' : picked && node === open || host ? ' on' : '';
          lines.push(`<path class="wire ${tone}${state}" d="M${from.right} ${from.y}C${mid} ${from.y} ${mid} ${y} ${x} ${y}"/>`);
        }
        dots.push(`<circle class="pin ${tone}" cx="${x}" cy="${y}" r="3"/>`);
      });
    });
    for (const element of hosts) { const from = place(element); dots.push(`<circle class="port ${element.classList[1]}${element.classList.contains('dim') ? ' dim' : ''}" cx="${from.right}" cy="${from.y}" r="5"/>`); }
    svg.innerHTML = lines.join('') + dots.join('');
  }

  const nearEnd = list => list.scrollTop + list.clientHeight > list.scrollHeight - 200 && list.scrollLeft + list.clientWidth > list.scrollWidth - 200;
  function start() {
    let frame = 0;
    $('resourceHosts').addEventListener('scroll', event => {
      if (!data) return;
      if (hostLimit < data.hosts.length && nearEnd(event.target)) { hostLimit += PAGE; render(); return; }
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => drawWires(current()));
    });
    $('resourceItems').addEventListener('scroll', event => {
      const node = data && current();
      if (!node || !nearEnd(event.target)) return;
      if (rowLimit < node.items.length) { rowLimit += PAGE; render(); }
      else if (node.more && full !== node.key) { full = node.key; load(true); }
    });
    $('view-resources').addEventListener('click', event => {
      const find = name => event.target.closest(`[data-${name}]`);
      const task = find('open-task'), finding = find('open-finding'), node = find('node'), chosen = find('host');
      if (task) { showView('overview'); selectTask(task.dataset.openTask); }
      else if (finding) { showView('findings'); selectFinding(Number(finding.dataset.openFinding)); }
      else if (node) { picked = node.dataset.node; render(); }
      else if (chosen) {
        host = host === chosen.dataset.host ? '' : chosen.dataset.host;
        if (chosen.closest('table')) { picked = ''; reveal = true; }
        load(true);
      }
    });
    new ResizeObserver(() => { if (data && currentView === 'resources') drawWires(current()); }).observe($('resourceMap'));
  }
  return { load, start };
})();
