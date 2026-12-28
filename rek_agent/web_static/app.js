const TOKEN=document.querySelector('meta[name="rek-console-token"]')?.content||new URLSearchParams(location.search).get('token')||readSessionToken();
function readSessionToken(){try{return sessionStorage.getItem('rek-token')||'';}catch{return '';}}
try{if(TOKEN)sessionStorage.setItem('rek-token',TOKEN);}catch{}
function savedRunId(){try{return localStorage.getItem('rek-run')||sessionStorage.getItem('rek-run')||'';}catch{return '';}}
function rememberRun(id){try{if(id)localStorage.setItem('rek-run',id);else localStorage.removeItem('rek-run');}catch{}try{if(id)sessionStorage.setItem('rek-run',id);else sessionStorage.removeItem('rek-run');}catch{}}
let runId=new URLSearchParams(location.search).get('run')||savedRunId();
let eventSource=null,poll=null,trafficPoll=null,selectedExchange=null,currentView='programs',currentBrowser=null,selectedTask=null,selectedFinding=null;
let currentAgents={},currentTasks={},currentFindings={},latestState=null;
let interactionEvents=[],interactionVisible=[],interactionRun='',interactionSeeded=false;
let sessions=[],lastSessionsFetch=0,programs=[];
history.replaceState({},'',location.pathname);
const $=id=>document.getElementById(id);
function esc(value){return String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function line(kind,text){const item=document.createElement('div');item.className='ev '+kind;item.textContent=text;$('log').appendChild(item);$('log').scrollTop=$('log').scrollHeight;}
async function api(path,options={}){options.headers={...(options.headers||{}),'X-REK-Token':TOKEN,'Content-Type':'application/json'};const response=await fetch(path+(path.includes('?')?'&':'?')+'token='+encodeURIComponent(TOKEN),options);const data=await response.json();if(!response.ok)throw new Error(data.error||response.statusText);return data;}
function showView(view){
  const settings=view==='setup';
  if(settings)view='programs';
  if(!$('view-'+view))return;
  if(view!=='overview')AgentsGraph.collapse();
  currentView=view;$('flowHint').hidden=view!=='home';$('chartTip').hidden=true;
  document.querySelectorAll('.view').forEach(x=>x.classList.remove('active'));
  $('view-'+view).classList.add('active');
  document.querySelectorAll('.tab').forEach(x=>{const active=x.dataset.view===view;x.classList.toggle('active',active);if(active)x.setAttribute('aria-current','page');else x.removeAttribute('aria-current');});
  if(view==='traffic')loadExchanges();if(view==='coverage')loadDedup();if(view==='report')loadReport('json');if(view==='interactions')renderInteractions();
  if(view==='home'){Flow.render(latestState,true);renderCurrentSession();loadSessions();}
  if(view==='programs'){loadPrograms(true);loadSessions();loadModels();loadSettings();}
  if(view==='overview'){populateAgentScope();AgentsGraph.render(latestState);}
  if(view==='resources')Resources.load(true);
  if(view==='methodology'){
    if(typeof Methodology!=='undefined')Methodology.load();
    else {const message=$('rkl-status-message')||$('methodologyContent');message.hidden=false;message.textContent='Restart the REK console to load the Methodology update, then reload this page.';}
  }
  if(settings)showProgramPane('settings');
}
async function startHunt(){const target=$('target').value.trim();if(!target){$('target').focus();return;}const button=$('startResearchButton');button.disabled=true;try{const scope=$('scope').value.trim();const data=await api('/api/hunts',{method:'POST',body:JSON.stringify({target,scope,goals:$('goals').value.trim(),program:$('programSelect').value,settings:runSettings()})});runId=data.run_id;rememberRun(runId);ensureInteractionRun();$('log').innerHTML='';line('running','Started autonomous research on '+data.target);recordInteraction({category:'system',status:'running',title:'Research started',detail:data.target,time:Date.now()/1000});connect();showView('home');loadSessions(true);}catch(error){notify(error.message);line('failed',error.message);recordInteraction({category:'system',status:'failed',title:'Could not start research',detail:error.message,time:Date.now()/1000});}finally{button.disabled=false;}}
function connect(){if(!runId)return;ensureInteractionRun();if(eventSource)eventSource.close();eventSource=new EventSource('/api/agent/'+runId+'/events?token='+encodeURIComponent(TOKEN));eventSource.onmessage=event=>renderEvent(JSON.parse(event.data));eventSource.addEventListener('end',()=>{eventSource.close();refresh();});if(poll)clearInterval(poll);poll=setInterval(refresh,2000);refresh();}
function ensureInteractionRun(){if(interactionRun===runId)return;interactionRun=runId;interactionEvents=[];interactionSeeded=false;latestState=null;if(!runId)return;try{interactionEvents=JSON.parse(sessionStorage.getItem('rek-interactions-'+runId)||'[]');if(!Array.isArray(interactionEvents))interactionEvents=[];}catch{interactionEvents=[];}}
function renderCurrentSession(){const panel=$('currentSession');if(!panel)return;const current=sessions.find(item=>item.run_id===runId);const target=latestState?.target||current?.target;if(!runId&&!target){panel.className='current-session muted';panel.textContent='No session open. Your previous runs will remain available here.';return;}const status=latestState?.status||current?.status||'restored';const done=latestState?.done??current?.done;const queued=current?.queued||0;panel.innerHTML=`<span class="state ${esc(status)}">${esc(status)}</span><div><b>${esc(target||runId)}</b><span class="meta">${esc(runId)}${done?' · evidence restored':''}${queued?` · ${queued} queued`:''}</span></div>`;}
function sessionTime(value){if(!value)return'';try{return new Date(value*1000).toLocaleString([],{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});}catch{return'';}}
let sessionRequest = 0;
function renderSessions() {
  $('sessionTotal').textContent=sessions.length;
  const list = $('sessionList');
  list.innerHTML = sessions.length ? `<div class="catalog-scroll"><table class="catalog-table"><caption class="sr-only">All saved research runs</caption><thead><tr><th>Target / run</th><th>Status</th><th>Updated</th><th>Completed</th><th>Queued</th><th>Failed</th><th>Requests</th><th>Actions</th></tr></thead><tbody>${sessions.map(item=>{
    const id=esc(item.run_id),target=esc(item.target);
    const blocked=item.delete_blocked??'Restart the REK console to enable session deletion.';
    return `<tr class="${item.run_id===runId?'selected':''}"><td><button class="text-button" data-open-session="${id}" aria-label="Open saved run ${id} for ${target}">${target}</button><span class="meta">${id}</span></td><td><span class="state ${esc(item.status)}">${esc(item.status)}</span></td><td>${esc(sessionTime(item.updated))}</td><td>${esc(item.tasks?.completed||0)}</td><td>${esc(item.queued||0)}</td><td>${esc(item.tasks?.failed||0)}</td><td>${esc(item.exchanges||0)}</td><td><button class="session-delete" data-delete-session="${id}" aria-label="Delete session for ${target}, ${id}" title="${esc(blocked||'Delete session')}"${blocked?' disabled':''}><svg class="icon" aria-hidden="true"><use href="#i-trash"/></svg>Delete</button></td></tr>`;
  }).join('')}</tbody></table></div>` : '<p class="muted">No saved sessions yet. Completed runs will stay here after a console restart.</p>';
  renderCurrentSession();
  if($('agentPane-graph')?.classList.contains('active'))populateAgentScope();
}
async function loadSessions(force = false) {
  if (!force && Date.now() - lastSessionsFetch < 8000) return;
  lastSessionsFetch = Date.now();
  const request = ++sessionRequest;
  try {
    const data = await api('/api/sessions');
    if (request !== sessionRequest) return;
    sessions = data.items || [];
    renderSessions();
    return sessions;
  } catch (error) {
    if (request === sessionRequest) $('sessionList').textContent = 'Could not load saved sessions: ' + error.message;
  }
}
const deleteDialog = $('deleteSessionDialog');
$('sessionList').addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || button.disabled) return;
  if (button.dataset.openSession) return openSession(button.dataset.openSession);
  const item = sessions.find(session => session.run_id === button.dataset.deleteSession);
  if (!item || item.delete_blocked) return;
  deleteDialog.dataset.runId = item.run_id;
  $('deleteTarget').textContent = item.target;
  $('deleteDetails').textContent = item.run_id + ' · ' + sessionTime(item.updated);
  $('deleteError').hidden = true;
  $('sessionFeedback').hidden = true;
  deleteDialog.showModal();
});
$('cancelDelete').onclick = () => deleteDialog.close();
deleteDialog.oncancel = event => { if ($('confirmDelete').disabled) event.preventDefault(); };
$('confirmDelete').onclick = async () => {
  const id = deleteDialog.dataset.runId;
  $('confirmDelete').disabled = $('cancelDelete').disabled = true;
  $('deleteError').hidden = true;
  try {
    await api('/api/sessions/' + encodeURIComponent(id), {method: 'DELETE'});
    sessionStorage.removeItem('rek-interactions-' + id);
    if (savedRunId() === id) rememberRun('');
    if (runId === id) {
      // Reset all console views, including cached reports and evidence.
      eventSource?.close();
      clearInterval(poll);
      clearInterval(trafficPoll);
      runId = '';
      location.replace('?token=' + encodeURIComponent(TOKEN));
      return;
    }
    deleteDialog.close();
    sessions = sessions.filter(item => item.run_id !== id);
    renderSessions();
    $('sessionFeedback').textContent = 'Session deleted.';
    $('sessionFeedback').hidden = false;
    await loadSessions(true);
  } catch (error) {
    $('deleteError').textContent = error.message;
    $('deleteError').hidden = false;
  } finally {
    $('confirmDelete').disabled = $('cancelDelete').disabled = false;
  }
};
async function loadPrograms(force=false){
  if(!force&&programs.length)return;
  try{
    const data=await api('/api/programs');programs=data.items||[];$('programTotal').textContent=programs.length;
    const select=$('programSelect'),current=select.value;
    select.innerHTML='<option value="">Custom target…</option>'+programs.map(item=>`<option value="${esc(item.id)}">${esc(item.name)} · ${item.scope_count} scope entries</option>`).join('');select.value=current;
    $('programList').innerHTML=programs.length?`<div class="catalog-scroll"><table class="catalog-table"><caption class="sr-only">All saved program profiles</caption><thead><tr><th>Program</th><th>Target</th><th>Scope entries</th><th>Execution profile</th><th>Settings</th></tr></thead><tbody>${programs.map(item=>`<tr><td><b>${esc(item.name)}</b></td><td class="code">${esc(item.target)}</td><td>${esc(item.scope_count)}</td><td>${esc(item.execution)}</td><td><button data-program="${esc(item.id)}" aria-label="Configure ${esc(item.name)}">Configure</button></td></tr>`).join('')}</tbody></table></div>`:'<p class="muted">No saved program profiles. Historical runs are available in Research sessions.</p>';
  }catch(error){$('programList').textContent='Could not load programs: '+error.message;}
}
$('programList').addEventListener('click',event=>{const button=event.target.closest('[data-program]');if(button)chooseProgram(button.dataset.program);});
async function chooseProgram(id){try{await loadSettings();const detail=await api('/api/programs/'+id);$('programSelect').value=id;$('target').value=detail.target;$('scope').value=(detail.in_scope||[]).join('\n');$('programSummary').textContent=`${detail.in_scope.length} scope entries · ${detail.execution} · saved program scope is enforced`;if($('setExecution')){$('setExecution').value=detail.execution;$('setExecution').disabled=true;}showView('setup');}catch(error){notify(error.message);}}
async function selectProgram(){const id=$('programSelect').value;if(!id){$('programSummary').textContent='Custom target. Enter only assets you are authorized to test.';if($('setExecution'))$('setExecution').disabled=false;return;}await chooseProgram(id);}
let settingsLoaded=false, settingsPending=null;
function loadSettings(){
  if(settingsLoaded)return Promise.resolve();
  if(!settingsPending)settingsPending=fetchSettings().finally(()=>{settingsPending=null;});
  return settingsPending;
}
async function fetchSettings(){if(settingsLoaded)return;try{const data=await api('/api/settings');const select=$('setExecution');if(select){select.innerHTML=(data.executions||[]).map(name=>`<option value="${esc(name)}">${esc(name.replaceAll('_',' '))}</option>`).join('');select.value=data.execution;}const set=(id,value)=>{if($(id))$(id).value=value;};set('setWorkers',data.workers);set('setPages',data.max_pages);set('setDepth',data.max_depth);set('setIntents',data.max_intents);set('setHosts',data.max_hosts);set('setRounds',data.research_rounds);set('setTaskTokens',data.task_tokens);set('setTotalTokens',data.max_total_tokens);if($('setAdaptive'))$('setAdaptive').checked=!!data.adaptive;settingsLoaded=true;}catch(error){$('modelStatus').textContent=error.message;}}
function runSettings(){const number=id=>{const value=$(id)?.value;return value===''||value==null?undefined:Number(value);};const settings={execution:$('setExecution')?.value||undefined,workers:number('setWorkers'),max_pages:number('setPages'),max_depth:number('setDepth'),max_intents:number('setIntents'),max_hosts:number('setHosts'),research_rounds:number('setRounds'),task_tokens:number('setTaskTokens'),max_total_tokens:number('setTotalTokens'),adaptive:$('setAdaptive')?$('setAdaptive').checked:undefined};Object.keys(settings).forEach(key=>settings[key]===undefined&&delete settings[key]);return settings;}
let sessionOpenRequest = 0;
async function openSession(id, {keepView=false} = {}) {
  const request = ++sessionOpenRequest;
  const previous = runId;
  if (!id || (id === runId && latestState)) return;
  $('sessionFeedback').hidden = true;
  try {
    const data = await api('/api/sessions/' + id + '/open', {method: 'POST', body: '{}'});
    if (request !== sessionOpenRequest || runId !== previous) return;
    eventSource?.close();
    runId = data.run_id;
    rememberRun(runId);
    selectedTask = selectedFinding = selectedExchange = null;
    currentTasks = {};
    currentFindings = {};
    currentAgents = {};
    ensureInteractionRun();
    latestState = null;
    notify('');
    connect();
    if(!keepView)showView('home');
    await loadSessions(true);
  } catch (error) {
    if (request === sessionOpenRequest) notify(error.message);
  }
}
function persistInteractions(){if(!runId)return;try{sessionStorage.setItem('rek-interactions-'+runId,JSON.stringify(interactionEvents.slice(-350)));}catch{}}
function recordInteraction(item,event={}){ensureInteractionRun();const time=Number(item.time||event.t||Date.now()/1000);const entry={category:item.category||'system',status:item.status||'running',title:String(item.title||'Research interaction'),detail:String(item.detail||'').slice(0,1200),time,taskId:item.taskId||event.data?.task_id||'',findingId:item.findingId||event.data?.finding_id||null,evidenceId:item.evidenceId||event.data?.evidence_id||null,id:item.id||`${event.kind||item.category}:${item.taskId||event.data?.task_id||''}:${item.title}:${Math.round(time*1000)}`};if(interactionEvents.some(existing=>existing.id===entry.id))return;interactionEvents.push(entry);interactionEvents=interactionEvents.slice(-350);persistInteractions();renderInteractions();}
function describeEvent(event){const kind=event.kind,data=event.data||{};const goal=data.goal||data.trigger||{};const objective=goal.objective||goal.url||goal.domain||'';const base={taskId:data.task_id||'',findingId:data.finding_id||null,evidenceId:data.evidence_id||null,time:event.t};switch(kind){
case'agent_started':return{...base,category:'agent',status:'running',title:`Agent started · ${data.role||'worker'}`,detail:`${data.skill||''} ${objective}`};
case'agent_finished':return{...base,category:'agent',status:data.status||'completed',title:`Agent ${data.status||'finished'} · ${data.role||'worker'}`,detail:data.error||'Task execution finished'};
case'task_queued':return{...base,category:'agent',status:'queued',title:`Task queued · ${data.role||'worker'}`,detail:`${data.skill||''} ${objective}`};
case'research_round':return{...base,category:'planner',status:'running',title:`Research round ${data.round||''}/${data.limit||''}`,detail:'Coordinator evaluating shared research state'};
case'research_plan':return{...base,category:'planner',status:'running',title:`Planner · ${data.role||'research'}`,detail:data.rationale||objective};
case'hypothesis':return{...base,category:'planner',status:'queued',title:`Hypothesis #${data.hypothesis_id||'new'}`,detail:data.statement||objective};
case'research_budget':return{...base,category:'planner',status:'running',title:'Research budget allocated',detail:`${JSON.stringify(data.allocated||{})} · ${data.candidate_targets||0} candidate targets`};
case'operator_goals':return{...base,category:'planner',status:'running',title:'Operator direction updated',detail:data.goals||''};
case'operator_handoff':return{...base,category:'system',status:'candidate',title:'Operator help requested',detail:`${data.question||''} Action: ${data.operator_action||''}`};
case'health_pause':return{...base,category:'system',status:'limited',title:'Target health auto-pause',detail:data.reason||''};
case'variant_analysis':return{...base,category:'agent',status:'running',title:'Variant analysis scheduled',detail:`${data.queued||0} sibling-parameter exploit checks queued`};
case'debrief_rejected':return{...base,category:'validation',status:'failed',title:'Worker debrief rejected by adjudicator',detail:(data.reasons||[]).join(', ')};
case'service_map':return{...base,category:'discovery',status:'completed',title:'Application and service map updated',detail:`${data.services||0} services · ${data.research_questions||0} research questions · generated and state-changing routes excluded`};
case'research_question':return{...base,category:'planner',status:'queued',title:`Research question · ${data.kind||'hypothesis'}`,detail:data.statement||objective};
case'research_result':return{...base,category:'agent',status:data.stopped_reason==='complete'?'completed':'limited',title:`Research result · ${data.role||'agent'}`,detail:data.summary||data.stopped_reason};
case'assistant':return{...base,category:'agent',status:'running',title:`${data.role||'Agent'} reasoning`,detail:data.text||''};
case'turn':return{...base,category:'agent',status:'running',title:`Model turn ${data.n||''}`,detail:JSON.stringify(data.budget||{})};
case'tool_call':return{...base,category:'tool',status:'running',title:`Tool call · ${data.name||'tool'}`,detail:String(data.input?.url||data.input?.domain||data.input?.host||data.input?.kind||data.input?.evidence_id||'Structured tool input')};
case'tool_result':return{...base,category:'tool',status:data.is_error?'failed':'completed',title:`Tool result · ${data.name||'tool'}`,detail:data.preview||''};
case'tool_execution':return{...base,category:'tool',status:data.status||'completed',title:`Execution · ${data.tool||'tool'}`,detail:`exit=${data.exit_code??'n/a'}`};
case'fast_recon':return{...base,category:'tool',status:'completed',title:`Passive discovery · ${data.domain||'domain'}`,detail:`${data.candidates||0} candidates · ${JSON.stringify(data.sources||[])} ${(data.errors||[]).join(' ')}`};
case'asset':return{...base,category:'discovery',status:'completed',title:`Asset observed · ${data.type||'other'}`,detail:data.value||''};
case'fact':return{...base,category:'discovery',status:'completed',title:`Shared fact #${data.id||''}`,detail:data.content||''};
case'competition':return{...base,category:'validation',status:'candidate',title:'Independent challenge scheduled',detail:data.reason||objective};
case'coordinator_debrief':return{...base,category:'validation',status:'candidate',title:`Competition debrief · ${data.competition_group||''}`,detail:`${data.decision||''} positive=${JSON.stringify(data.positive_experiments||[])} negative=${JSON.stringify(data.negative_experiments||[])}`};
case'validation':return{...base,category:'validation',status:data.verdict==='reproduced'?'completed':'limited',title:`Independent validation · ${data.verdict||'inconclusive'}`,detail:`Finding #${data.finding_id||''} · ${data.rationale||''} ${data.next_step||''}`};
case'evidence_review':return{...base,category:'validation',status:data.matches?'completed':'failed',title:`Evidence review · finding #${data.finding_id||''}`,detail:`${data.matches?'Verbatim quote confirmed':'Quote rejected'}${data.validation?' · '+data.validation:''}`};
case'finding':return{...base,findingId:data.id,category:'finding',status:'candidate',title:`[${data.severity||'info'}] ${data.title||'Candidate finding'}`,detail:`Finding #${data.id||''} requires independent review`};
case'finding_review':return{...base,findingId:data.id||data.finding_id,category:'finding',status:data.status||'needs_review',title:`Finding review · #${data.id||data.finding_id||''}`,detail:data.note||data.status||''};
case'duplicate_candidate':return{...base,category:'finding',status:'candidate',title:'Duplicate candidate linked',detail:`Finding #${data.finding_id} → #${data.duplicate_of} · ${data.reason||''}`};
case'negative_result_reused':return{...base,category:'planner',status:'completed',title:'Negative result reused',detail:data.role||''};
case'planner_unavailable':return{...base,category:'planner',status:'failed',title:'Planner unavailable',detail:data.reason||''};
case'planner_rejected':return{...base,category:'planner',status:'failed',title:`Planner proposal rejected · ${data.role||''}`,detail:data.reason||''};
case'llm_try':return{...base,category:'planner',status:'running',title:`Model request · ${data.profile||''}`,detail:data.model||''};
case'llm_ok':return{...base,category:'planner',status:'completed',title:`Model response · ${data.profile||''}`,detail:`tools: ${(data.tool_calls||[]).join(', ')||'final response'}`};
case'llm_fallback':return{...base,category:'planner',status:'limited',title:`Model fallback · ${data.profile||''}`,detail:data.error||''};
case'model_budget_exhausted':return{...base,category:'planner',status:'limited',title:'Model token budget exhausted',detail:`${data.total_model_tokens||0} tokens used`};
case'scope_block':case'approval_block':return{...base,category:'system',status:'failed',title:`Blocked · ${data.tool||kind}`,detail:data.reason||(data.targets||[]).join(', ')};
case'run_paused':return{...base,category:'system',status:'paused',title:'Research paused',detail:'Queued work is preserved'};
case'run_resumed':return{...base,category:'system',status:'running',title:'Research resumed',detail:'Workers can claim queued tasks'};
case'run_stopping':return{...base,category:'system',status:'cancelled',title:'Research stopping',detail:data.reason||''};
case'swarm_start':return{...base,category:'system',status:'running',title:'Research engine started',detail:`${data.target||''} · ${data.workers||0} workers`};
case'swarm_end':return{...base,category:'system',status:data.stopped||'completed',title:`Research engine ${data.stopped||'finished'}`,detail:JSON.stringify(data.tasks||data.summary||{})};
case'stopped':return{...base,category:'system',status:'failed',title:'Research stopped',detail:data.reason||''};
case'run_start':return{...base,category:'agent',status:'running',title:`Agent objective · ${data.role||'worker'}`,detail:data.goal||''};
case'run_end':return{...base,category:'agent',status:data.stopped==='complete'?'completed':'limited',title:'Agent context closed',detail:`${data.turns||0} turns · ${data.findings||0} findings`};
default:return{...base,category:'system',status:'running',title:String(kind).replaceAll('_',' '),detail:objective||JSON.stringify(data).slice(0,500)};}}
function renderEvent(event){const item=describeEvent(event);line(item.status,`${item.title}${item.detail?' — '+item.detail.slice(0,500):''}`);recordInteraction(item,event);}
let stateRequest = 0, lastStateResponse = 0;
async function refresh() {
  if (!runId) return;
  const id = runId, request = ++stateRequest;
  // Polls can arrive out of order, including after another saved session was selected.
  const stale = () => id !== runId || request < lastStateResponse;
  try {
    const state = await api('/api/agent/' + id + '/state');
    if (stale()) return;
    lastStateResponse = request;
    ensureInteractionRun();
    latestState = state;
    const error = state.done && state.error && state.error !== state.status ? state.error : '';
    if (error || $('notice').dataset.source === 'state') notify(error, 'state');
    seedInteractions(state);
    renderHeader(state);
    renderCurrentSession();
    loadSessions();
    const open = (state.findings || []).filter(item => ['candidate', 'needs_review'].includes(item.status)).length;
    $('findingCount').textContent = open;
    const tested = state.coverage.filter(item => item.state === 'tested').length;
    $('coverageCount').textContent = `${state.coverage.length ? Math.round(tested / state.coverage.length * 100) : 0}% tested · ${tested} of ${state.coverage.length}`;
    if (state.models?.length) $('modelStatus').textContent = state.models.map(model => model.model + ' · ' + model.provider).join(' → ');
    renderAgents(state.agents);
    renderTasks(state);
    renderFindings(state.findings);
    renderCoverage(state.coverage);
    renderFacts(state.facts || []);
    Flow.render(state);
    if($('agentPane-graph')?.classList.contains('active'))AgentsGraph.render(state);
    Resources.load();
    renderInteractions();
  } catch (error) {
    if (stale()) return;
    lastStateResponse = request;
    notify(error.message, 'state');
  }
}
function seedInteractions(state){if(interactionSeeded)return;interactionSeeded=true;const derived=[];for(const task of state.tasks||[]){let goal={};try{goal=JSON.parse(task.goal||'{}')}catch{}derived.push({id:`task:${task.id}:${task.status}:${task.updated}`,category:'agent',status:task.status,title:`${task.role} · ${task.status}`,detail:resultText(task)||goal.objective||goal.url||task.skill,time:task.updated||task.created,taskId:task.id});}for(const item of state.experiments||[]){derived.push({id:`experiment:${item.id}:${item.status}:${item.verdict}:${item.updated}`,category:'validation',status:item.status==='failed'?'failed':item.verdict==='reproduced'?'completed':'candidate',title:`${item.kind} · ${item.verdict||item.status}`,detail:item.rationale||item.next_step||item.name,time:item.updated||item.created,taskId:item.task_id,evidenceId:item.test_evidence_id});}for(const fact of state.facts||[]){derived.push({id:`fact:${fact.id}`,category:'discovery',status:'completed',title:`Shared fact #${fact.id} · ${fact.source||'agent'}`,detail:fact.content,time:fact.created,taskId:fact.task_id||''});}for(const item of derived){if(!interactionEvents.some(existing=>existing.id===item.id))interactionEvents.push(item);}interactionEvents.sort((a,b)=>a.time-b.time);interactionEvents=interactionEvents.slice(-350);persistInteractions();}
function interactionTime(value){if(!value)return'—';try{return new Date(value*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});}catch{return'—';}}
function renderInteractions(){const count=$('interactionCount');if(count)count.textContent=interactionEvents.length;const timeline=$('interactionTimeline');if(!timeline)return;const filter=$('interactionFilter')?.value||'all';interactionVisible=interactionEvents.filter(item=>filter==='all'||item.category===filter).slice(-250).reverse();timeline.innerHTML=interactionVisible.map((item,index)=>`<article class="interaction-item clickable ${esc(item.status)}" tabindex="0" onclick="openInteraction(${index})"><time>${esc(interactionTime(item.time))}</time><span class="interaction-node"></span><div><b>${esc(item.title)}</b>${item.detail?`<p>${esc(item.detail)}</p>`:''}</div><span class="meta">${esc(item.category)}</span></article>`).join('')||'<span class="muted">No interactions match this filter.</span>';}
function notify(message, source = '') {
  const notice = $('notice');
  notice.textContent = message || '';
  notice.hidden = !message;
  notice.dataset.source = source;
}
function runState(state){return !state.done&&state.state==='paused'?'paused':state.status||'idle';}
function renderHeader(state){const value=runState(state);const tone={completed:'clear',running:'active',paused:'active',stopping:'active',failed:'failed',cancelled:'failed'}[value]||'';$('headerTarget').textContent=state.target||'No target selected';$('headerTarget').title=state.run_id||'';$('runStatus').textContent=value;$('runStatus').className='run-status '+tone;const canPause=!state.done&&value!=='paused';const stopped=!!state.done&&value==='cancelled';const label=stopped?'Stopped runs cannot be resumed':canPause?'Pause run':'Resume run';const button=$('pauseButton');button.disabled=stopped;button.title=label;button.setAttribute('aria-label',label);button.querySelector('use').setAttribute('href',canPause?'#i-pause':'#i-play');$('stopButton').disabled=!!state.done;}
function applyTheme(theme){document.documentElement.dataset.theme=theme;const label=theme==='dark'?'Switch to light theme':'Switch to dark theme';$('themeButton').title=label;$('themeButton').setAttribute('aria-label',label);$('themeButton').querySelector('use').setAttribute('href',theme==='dark'?'#i-sun':'#i-moon');}
function toggleTheme(){const theme=document.documentElement.dataset.theme==='dark'?'light':'dark';try{localStorage.setItem('rek-theme',theme);}catch{}applyTheme(theme);}
function openInteraction(index){const item=interactionVisible[index];if(!item)return;if(item.findingId&&currentFindings[item.findingId]){showView('findings');selectFinding(item.findingId);return;}if(item.taskId&&currentTasks[item.taskId]){showView('overview');selectTask(item.taskId);return;}if(item.evidenceId){showEvidence(item.evidenceId);}}
function clearInteractions(){interactionEvents=[];interactionVisible=[];interactionSeeded=true;persistInteractions();renderInteractions();}
function renderAgents(agents){currentAgents=Object.fromEntries(agents.map(agent=>[agent.id,agent]));}
function resultText(task){if(task.error)return task.error;const value=Flow.parse(task.result);if(value.rationale||value.summary)return value.rationale||value.summary;const parts=Object.entries(value).filter(([,item])=>['string','number','boolean'].includes(typeof item)||Array.isArray(item)).map(([key,item])=>`${key.replaceAll('_',' ')}: ${Array.isArray(item)?item.length:item}`);return parts.join(' · ')||task.result||'';}
function renderTasks(state){const tasks=Flow.model(state);currentTasks=Object.fromEntries(tasks.map(task=>[task.id,task]));const counts=tasks.reduce((out,task)=>{const key=task.statusText==='not run'?'not run':task.status;out[key]=(out[key]||0)+1;return out;},{});$('taskSummary').textContent=Object.entries(counts).map(([key,value])=>`${value} ${key}`).join(' · ')||'No tasks';$('tasks').innerHTML=tasks.map(task=>`<tr class="clickable ${task.id===selectedTask?'selected':''}" tabindex="0" onclick="selectTask('${esc(task.id)}')"><td class="code">${task.code}</td><td>${esc(Flow.roleName(task.role))}</td><td>${esc(task.label)}</td><td class="muted"><span class="clamp">${esc(resultText(task))}</span></td><td><span class="state ${task.outcome}">${Flow.icon(task.outcome)}${esc(task.statusText)}</span></td></tr>`).join('')||'<tr><td colspan="5" class="muted">No tasks yet</td></tr>';}
function selectTask(id){const task=currentTasks[id];if(!task)return;selectedTask=id;document.querySelectorAll('#tasks tr').forEach((row,index)=>row.classList.toggle('selected',Object.keys(currentTasks)[index]===id));const goal=Flow.parse(task.goal);const agent=currentAgents[task.agent_id]||{};$('taskDetail').classList.remove('muted');$('taskDetail').innerHTML=`<div class="detail-title"><b>${task.code} ${esc(Flow.roleName(task.role))}</b><span class="state ${task.outcome}">${Flow.icon(task.outcome)}${esc(task.statusText)}</span></div><dl><dt>Objective</dt><dd>${esc(goal.objective||goal.url||task.label)}</dd><dt>Result</dt><dd>${esc(resultText(task)||'Waiting for an available worker')}</dd><dt>Skill</dt><dd>${esc(task.skill)}</dd><dt>Model</dt><dd>${esc(agent.model||'None (deterministic)')}</dd><dt>Usage</dt><dd>${agent.turns||task.turns||0} turns · ${(agent.input_tokens||0)+(agent.output_tokens||0)||task.tokens||0} tokens · ${task.requests.length} requests</dd><dt>Agent ID</dt><dd class="code">${esc(task.agent_id||'queued')}</dd></dl>${task.findings.length?`<div class="detail-actions">${task.findings.map(item=>`<button onclick="showView('findings');selectFinding(${item.id})">Open finding #${item.id}</button>`).join('')}</div>`:''}<details><summary>Task input and raw result</summary><pre>${esc(JSON.stringify({goal,result:Flow.parse(task.result)},null,2))}</pre></details>`;}
function renderFindings(findings){currentFindings=Object.fromEntries(findings.map(finding=>[finding.id,finding]));$('findings').innerHTML=findings.map(finding=>`<tr class="clickable ${finding.id===selectedFinding?'selected':''}" data-finding="${finding.id}" tabindex="0" onclick="selectFinding(${finding.id})"><td><span class="severity ${esc(finding.severity)}">${esc(finding.severity)}</span></td><td>${esc(finding.title)}</td><td class="${esc(finding.status)}">${esc(finding.status.replaceAll('_',' '))}</td><td>${esc(finding.confidence||0)}</td><td>${finding.evidence_id?'#'+esc(finding.evidence_id):'unlinked'}</td></tr>`).join('')||'<tr><td colspan="5" class="muted">No findings</td></tr>';}
function selectFinding(id){const finding=currentFindings[id];if(!finding)return;selectedFinding=finding.id;document.querySelectorAll('#findings tr').forEach(row=>row.classList.toggle('selected',Number(row.dataset.finding)===finding.id));$('findingDetail').classList.remove('muted');let detail={};try{detail=JSON.parse(finding.detail||'{}')}catch{detail={description:finding.detail}}const next=detail.required_next_validation||detail.impact||'Independently reproduce the evidence and document impact before disclosure.';$('findingDetail').innerHTML=`<div class="detail-title"><b>${esc(finding.title)}</b><span class="severity ${esc(finding.severity)}">${esc(finding.severity)}</span></div><dl><dt>Status</dt><dd class="${esc(finding.status)}">${esc(finding.status.replaceAll('_',' '))}</dd><dt>Why it matters</dt><dd>${esc(detail.description||finding.detail||'')}</dd><dt>Captured evidence</dt><dd class="code">${esc(finding.evidence||'None')}</dd><dt>Limitations</dt><dd>${esc(detail.limitations||finding.verification||'Candidate evidence requires independent review.')}</dd><dt>Next step</dt><dd>${esc(next)}</dd><dt>Confidence</dt><dd>${esc(finding.confidence||0)}</dd></dl><div class="detail-actions"><button onclick="reviewFinding(${finding.id},'verified')">Mark verified</button><button onclick="reviewFinding(${finding.id},'rejected')">Reject</button><button onclick="reviewFinding(${finding.id},'needs_review')">Needs review</button>${finding.evidence_id?`<button onclick="showEvidence(${finding.evidence_id})">Show captured evidence</button>`:''}</div><details><summary>Full local finding record</summary><pre>${esc(JSON.stringify(finding,null,2))}</pre></details>`;}
function renderFacts(facts){$('facts').innerHTML=facts.slice(-12).reverse().map(fact=>`<div class="facts-item"><span class="muted">#${fact.id} · ${esc(fact.source||'agent')}</span><br>${esc(fact.content)}</div>`).join('')||'<span class="muted">Shared observations will appear here.</span>';}
function renderCoverage(items){$('coverage').innerHTML=items.map(item=>`<tr><td>${esc(item.value)}</td><td>${esc(item.type)}</td><td class="${item.state==='tested'?'completed':'muted'}">${esc(item.state)}</td><td>${item.findings}</td></tr>`).join('');}
async function reviewFinding(id,status){const note=prompt('Independent review note:');if(note===null)return;await api('/api/agent/'+runId+'/findings/'+id,{method:'POST',body:JSON.stringify({status,note})});refresh();}
async function control(action){if(!runId)return;let data;try{data=await api('/api/agent/'+runId+'/'+action,{method:'POST',body:'{}'});}catch(error){notify(error.message);return null;}await refresh();return data;}
function stopRun(){return control('stop');}
async function toggleRun(){if(!latestState)return;const wasDone=latestState.done;const paused=runState(latestState)==='paused';const action=wasDone||paused?'resume':'pause';const data=await control(action);if(action==='resume'&&wasDone&&data&&data.queued===0)notify('Session resumed without replaying completed work. No queued scoped tasks remain.');if(wasDone)connect();}
async function loadExchanges(){if(!runId)return;const data=await api('/api/agent/'+runId+'/exchanges?limit=300');const items=data.items||[];$('exchangeList').innerHTML=items.map(item=>`<div class="exchange ${selectedExchange===item.id?'selected':''}" onclick="selectExchange(${item.id})"><b>#${item.id} ${esc(item.request.method||item.tool)} ${esc(item.response.status||'')}</b><br><span class="muted">${esc(item.request.url||item.target)}</span></div>`).join('')||'<span class="muted">No traffic</span>';}
async function selectExchange(id){selectedExchange=id;$('replayButton').disabled=false;const data=await api('/api/agent/'+runId+'/exchanges/'+id);const request=data.request||{};const response=data.response||{};$('exchangeDetail').innerHTML='';const pre=document.createElement('pre');pre.className='exchange-detail';pre.textContent=`${request.method||''} ${request.url||data.target||''}\n\n[request headers]\n${JSON.stringify(request.headers||{},null,2)}\n\n[request body]\n${request.body||''}\n\n[response ${response.status||''}]\n${JSON.stringify(response.headers||{},null,2)}\n\n[response body]\n${response.body||response.body_preview||''}`;$('exchangeDetail').appendChild(pre);loadExchanges();}
function showEvidence(id){showView('traffic');selectExchange(id);}
async function replayExchange(){if(!selectedExchange)return;$('replayButton').disabled=true;try{const data=await api('/api/agent/'+runId+'/exchanges/'+selectedExchange+'/replay',{method:'POST',body:'{}'});line('running',`Replay #${selectedExchange} → #${data.evidence_id}: HTTP ${data.status}`);await loadExchanges();await selectExchange(data.evidence_id);}catch(error){line('failed',error.message);$('replayButton').disabled=false;}}
async function loadDedup(){if(!runId)return;const data=await api('/api/agent/'+runId+'/dedup');$('clusters').innerHTML=(data.clusters||[]).map(cluster=>`<article class="cluster"><b>${esc(cluster.root_cause)}</b><p>findings: ${cluster.finding_ids.map(id=>'#'+id).join(', ')}</p><p class="muted">score ${esc(cluster.score)} · ${esc(cluster.reason)}</p></article>`).join('')||'<span class="muted">No clusters</span>';}
async function loadReport(format){if(!runId)return;const path=format==='markdown'?'/api/agent/'+runId+'/report.md':'/api/agent/'+runId+'/report';if(format==='markdown'){const response=await fetch(path+'?token='+encodeURIComponent(TOKEN),{headers:{'X-REK-Token':TOKEN}});$('report').textContent=await response.text();$('downloadReport').href=path+'?token='+encodeURIComponent(TOKEN);}else{const data=await api(path);$('report').textContent=JSON.stringify(data,null,2);}}
async function startBrowser(){if(!runId)return;try{const data=await api('/api/agent/'+runId+'/browser',{method:'POST',body:JSON.stringify({headless:$('headless').checked,channel:'chrome'})});currentBrowser=data.id;$('browserStatus').textContent=currentBrowser+' · '+data.status;$('browserOutput').textContent='Browser ready. Navigate to a scoped URL or use Take over for manual authentication.';}catch(error){$('browserOutput').textContent=error.message;}}
async function browserAction(action,body={}){if(!currentBrowser)return;const data=await api('/api/agent/'+runId+'/browser/'+currentBrowser+'/action',{method:'POST',body:JSON.stringify({action,...body})});return data;}
async function browserGoto(){const url=$('browserUrl').value.trim();if(!url)return;try{const data=await browserAction('goto',{url});$('browserOutput').textContent='Navigated to '+data.url;}catch(error){$('browserOutput').textContent=error.message;}}
async function browserCapture(action){try{const data=await browserAction(action);if(data.artifact_id){$('browserOutput').textContent=action+' artifact: '+data.artifact_id+'\n\n'+(data.preview||'');if(action==='screenshot'){const image=$('browserScreenshot');image.src='/api/agent/'+runId+'/artifacts/'+data.artifact_id+'?token='+encodeURIComponent(TOKEN);image.style.display='block';}}else{$('browserOutput').textContent=JSON.stringify(data,null,2);}}catch(error){$('browserOutput').textContent=error.message;}}
async function browserTakeover(){if(!currentBrowser)return;try{const data=await api('/api/agent/'+runId+'/browser/'+currentBrowser+'/takeover',{method:'POST',body:'{}'});$('browserStatus').textContent=currentBrowser+' · operator control';}catch(error){$('browserOutput').textContent=error.message;}}
async function browserHandback(){if(!currentBrowser)return;const data=await api('/api/agent/'+runId+'/browser/'+currentBrowser+'/handback',{method:'POST',body:'{}'});$('browserStatus').textContent=currentBrowser+' · agent control';}
async function stopBrowser(){if(!currentBrowser)return;await api('/api/agent/'+runId+'/browser/'+currentBrowser+'/stop',{method:'POST',body:'{}'});currentBrowser=null;$('browserStatus').textContent='No browser session';$('browserScreenshot').style.display='none';}
async function loadModels(){try{const data=await api('/api/models');if(data.active?.length){$('modelStatus').textContent=data.active.map(model=>model.model+' · '+model.provider).join(' → ');if(!$('modelName').placeholder.includes(data.active[0].model))$('modelName').placeholder=data.active[0].model;}if(data.local_models?.length)$('modelName').placeholder=data.local_models[0];}catch(error){$('modelStatus').textContent=error.message;}}
const PROVIDER_HINTS={nvidia:{model:'moonshotai/kimi-k3.1-pro',base:'https://integrate.api.nvidia.com/v1',key:'NVIDIA_API_KEY — paste your build.nvidia.com key'},openrouter:{model:'anthropic/claude-sonnet-4.5',base:'https://openrouter.ai/api/v1',key:'OPENROUTER_API_KEY'},openai:{model:'gpt-4o-mini',base:'https://api.openai.com/v1',key:'OPENAI_API_KEY'},anthropic:{model:'claude-sonnet-5-5',base:'https://api.anthropic.com',key:'ANTHROPIC_API_KEY'},local:{model:'auto-detect installed Ollama model',base:'http://127.0.0.1:11434',key:'no key needed'},auto:{model:'auto-detect or provider default',base:'https://provider.example/v1',key:'not written to disk or evidence'}};
function onProviderChange(){const hint=PROVIDER_HINTS[$('modelProfile').value]||PROVIDER_HINTS.auto;if($('modelName'))$('modelName').placeholder=hint.model;if($('modelBase'))$('modelBase').placeholder=hint.base;if($('apiKey'))$('apiKey').placeholder=hint.key;}
async function configureModel(){const button=$('modelButton');button.disabled=true;try{const data=await api('/api/models',{method:'POST',body:JSON.stringify({profile:$('modelProfile').value,model:$('modelName').value.trim(),base_url:$('modelBase').value.trim(),api_key:$('apiKey').value})});$('apiKey').value='';$('modelStatus').textContent=data.active.map(model=>model.model+' · '+model.provider).join(' → ')+' · key memory only';line('completed','Decision model configured for subsequent agents.');}catch(error){$('modelStatus').textContent=error.message;line('failed',error.message);}finally{button.disabled=false;}}
async function loadSkills(){try{const skills=await api('/api/skills');$('skills').innerHTML=skills.map(skill=>`<div><b>${esc(skill.name)}</b><br><span class="muted">${esc(skill.phase)}</span></div>`).join('');}catch(error){$('skills').textContent=error.message;}}
function toggleSessions(force){const body=$('sessionsBody'),btn=$('sessionsToggle');if(!body||!btn)return;const show=typeof force==='boolean'?force:body.hidden;body.hidden=!show;btn.setAttribute('aria-expanded',String(show));btn.textContent=show?'Hide saved sessions':'Show saved sessions';try{localStorage.setItem('rek-sessions-open',show?'1':'0');}catch{}if(show)loadSessions(true);}
function showProgramPane(pane){
  const panes={targets:$('programPane-targets'),sessions:$('programPane-sessions'),settings:$('view-setup')};
  if(!panes[pane])return;
  const navs={targets:$('programsNavTargets'),sessions:$('programsNavSessions'),settings:$('programsNavSettings')};
  for(const [key,el] of Object.entries(panes)){
    const active=key===pane;el.hidden=!active;el.classList.toggle('active',active);
    navs[key].classList.toggle('active',active);
    if(active)navs[key].setAttribute('aria-current','page');else navs[key].removeAttribute('aria-current');
  }
  try{localStorage.setItem('rek-program-pane',pane);}catch{}
  if(pane==='targets')loadPrograms();
  if(pane==='sessions'){toggleSessions(true);renderCurrentSession();}
  if(pane==='settings'){loadModels();loadSettings();}
}
function showAgentPane(pane){if(pane!=='graph')AgentsGraph.collapse();const panes={graph:$('agentPane-graph'),details:$('agentPane-details')};if(!panes[pane])return;Object.entries(panes).forEach(([key,el])=>{if(el)el.classList.toggle('active',key===pane);});const navs={graph:$('agentsNavGraph'),details:$('agentsNavDetails')};Object.entries(navs).forEach(([key,el])=>{if(!el)return;const on=key===pane;el.classList.toggle('active',on);if(on)el.setAttribute('aria-current','page');else el.removeAttribute('aria-current');});try{localStorage.setItem('rek-agent-pane',pane);}catch{}if(pane==='graph'){populateAgentScope();AgentsGraph.render(latestState);}}
function populateAgentScope(){const sel=$('agentScope');if(!sel)return;const cur=sel.value;const opts=['<option value="active">Active run'+(latestState?.target?' · '+esc(latestState.target):(runId?' · '+esc(runId):''))+'</option>'];for(const s of sessions){if(s.run_id===runId)continue;opts.push(`<option value="${esc(s.run_id)}">${esc(s.target||s.run_id)} · ${esc(sessionTime(s.updated))}</option>`);}sel.innerHTML=opts.join('');sel.value=(cur&&[...sel.options].some(o=>o.value===cur))?cur:'active';}
async function onAgentScope(){const sel=$('agentScope');const v=sel.value;if(v==='active'){AgentsGraph.render(latestState);return;}sel.disabled=true;AgentsGraph.reset();try{await openSession(v);}finally{sel.disabled=false;}showView('overview');showAgentPane('graph');}
document.addEventListener('keydown',event=>{if((event.key==='Enter'||event.key===' ')&&event.target.matches('.clickable[tabindex]')){event.preventDefault();event.target.click();}});
applyTheme(document.documentElement.dataset.theme);Flow.start();Resources.start();Flow.render(null);
$('sessionsBody').hidden=false;
try{showProgramPane(localStorage.getItem('rek-program-pane')||'targets');}catch{showProgramPane('targets');}
try{showAgentPane(localStorage.getItem('rek-agent-pane')==='details'?'details':'graph');}catch{showAgentPane('graph');}
async function initializeConsole(){
  loadModels();loadSkills();loadPrograms(true);loadSettings();
  const remembered=runId;
  const items=await loadSessions(true);
  if(!items||runId!==remembered||sessionOpenRequest)return;
  const id=items.some(item=>item.run_id===remembered)?remembered:items[0]?.run_id;
  if(id)await openSession(id,{keepView:true});
  else {runId='';rememberRun('');renderCurrentSession();}
}
initializeConsole();
