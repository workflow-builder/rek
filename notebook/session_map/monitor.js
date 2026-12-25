"use strict";

const $ = id => document.getElementById(id);
const svgNS = "http://www.w3.org/2000/svg";
const paths = {
  down:"m6 9 6 6 6-6", left:"m15 6-6 6 6 6",right:"m9 6 6 6-6 6",x:"m6 6 12 12M6 18 18 6",
  sun:"M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1.5 1.5m13 13L20 20M4 20l1.5-1.5m13-13L20 4",
  moon:"M21 13A9 9 0 1 1 11 3q-2 12 10 10Z",
  folder:"M3 7V4h7l3 3h7v3M2 10h20l-2 10H4z",
  map:"M2 9h6v6H2zM16 3h6v6h-6zM16 15h6v6h-6zM8 12h4m4-6h-2q-2 0-2 2v8q0 2 2 2h2",
  pulse:"M2 12h5l3-9 4 18 3-9h5",list:"M3 5l5 5-5 5M11 16h10",
  scope:"M9 3H3v6m12-6h6v6M3 15v6h6m12-6v6h-6M8 12h8m-4-4v8",
  expand:"M9 3H3v6m12-6h6v6M3 15v6h6m12-6v6h-6",
  shrink:"M3 9h6V3m6 0v6h6M9 21v-6H3m18 0h-6v6",
  link:"M10 13a4 4 0 0 0 6 0l4-4a4 4 0 0 0-6-6l-2 2M14 11a4 4 0 0 0-6 0l-4 4a4 4 0 1 0 6 6l2-2",
  shield:"M12 2 4 5v6q0 7 8 11 8-4 8-11V5z M9 12l2 2 4-4",
  stack:"m2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  txt:"M5 2h9l5 5v15H5zM14 2v6h5M9 12h6m-6 4h4",
  csv:"M3 4h18v16H3zM3 9h18M3 14h18M9 4v16",
  md:"M2 5h20v14H2zM5 15V9l3 4 3-4v6m6-6v6m-2-2 2 2 2-2",
  json:"M9 3C3 3 10 12 3 12c7 0 0 9 6 9M15 3c6 0-1 9 6 9-7 0 0 9-6 9",
  log:"M4 4h16v16H4zM7 9l3 3-3 3m6 0h4",
  note:"M12 4H4v16h16v-8m-9 1-1 3 3-1L22 6l-3-3z",
  review:"M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M8 12l3 3 5-6",
  info:"M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5m0-9v.5",
  clock:"M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l4 2",
  pause:"M6 5h4v14H6zM14 5h4v14h-4z",play:"M6 4v16l13-8z",
  import:"M4 15v5h16v-5M12 3v12m-5-5 5 5 5-5",
  preview:"M2 12q10-16 20 0-10 16-20 0M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  filter:"M2 5h20M5 12h14m-11 7h8",
  box:"m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10M8 5l9 4",
  files:"M9 4h8l4 4v11H9zM4 9v13h12",
};
function el(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...children);
  return node;
}
function svg(tag, attrs, parent) {
  const node = document.createElementNS(svgNS, tag);
  for (const [name,v] of Object.entries(attrs)) node.setAttribute(name, v);
  if (parent) parent.append(node);
  return node;
}
function icon(name) {
  const node = svg("svg",{viewBox:"0 0 24 24", class:"ico", "aria-hidden":"true"});
  svg("path",{d:paths[name]},node);
  return node;
}
function button(cls, label, active, fn, ...children) {
  const node = el("button",cls,...children);
  node.setAttribute("aria-label",label);
  node.title = label;
  if (active !== null) node.setAttribute("aria-pressed",String(active));
  node.onclick = fn;
  return node;
}
const pad = x => String(x).padStart(2,"0");
const live = document.documentElement.hasAttribute("data-live");
const sid = i => "S" + pad(live ? sessions[i].id : i+1);
const fileRef = id => "F"+String(id).padStart(3,"0");
const windowTask = w => w.task + (w.file ? " · "+fileRef(w.file) : "");
function currentTask(s){
  if(s.windows.length>1)return count(s.windows.length,"window");
  if(!s.windows.length)return s.command ? "CLI · "+s.command.task : "Pinned";
  const w=s.windows[0];
  const label={"Viewing evidence":"Evidence","Viewing note":"Note","Drafting note":"Drafting","Reviewing note":"Reviewing"}[w.task]||w.task;
  return label+(w.file?" · "+fileRef(w.file):"");
}
const count = (n,noun) => n + " " + noun + (n === 1 ? "" : "s");
const clock = t => new Date(t*1000).toISOString().slice(11,19);
const short = n => n.toLocaleString("en-US");
const ago = seconds => seconds < 60 ? "just now" : seconds < 3600 ? Math.floor(seconds/60)+"m ago" :
  seconds < 86400 ? Math.floor(seconds/3600)+"h ago" : Math.floor(seconds/86400)+"d ago";
const types = ["md","json","txt","csv","log"];
const operations = {
  import:["File imported","violet","import"], draft:["Note drafted","pink","note"],
  review:["Note reviewed","green","review"], preview:["Export previewed","blue","preview"],
  open:["Notebook created","gray","folder"]
};
const outcomes = [
  {name:"Reviewed",color:"green",icon:"review"},
  {name:"In review",color:"pink",icon:"clock"},
  {name:"Uncited",color:"violet",icon:"txt"}
];
const stageOf = f => !f[2] ? 2 : f[2] > f[3] ? 1 : 0;
const percent = (n,total) => total ? Math.round(n*100/total)+"%" : "—";
const total = (rows,fn) => rows.reduce((n,r)=>n+fn(r),0);
const groups = ["review","draft","import"];
const canWatch = typeof window.showOpenFilePicker === "function";
let dataset, sessions, edges, byFile, recent;
let selected=0, sharedOnly=false, focusOnly=false, highlight=null, kind="demo";
let running=true, handle=null, stamp=0, sourceVersion=0, seconds=0, busy=false;
let demoTick=0, plotData, logLimit=80;
let connected=false, failed=false;

// A repeatable fictional workload. No events are fabricated for imported data.
function example() {
  const at=Date.UTC(2026,9,14,14,32,10)/1000;
  let seed=17, counter=0;
  function rand() {
    seed=(Math.imul(seed,1664525)+1013904223)>>>0;
    return seed/4294967296;
  }
  const names=["Release readiness","Data retention","Client upgrade","Export quality","Access review","Archive policy"];
  const groups = [[1,2,3,4,5,6,7,8],[1,2,3,9,10],[4,5,6,11,12],[7,8,9,10,13],[3,11,12,13],[2,8,10]];
  counter=13;
  const sessions=names.map((name,i)=>{
    const files=[], events=[];
    const last=at-[5,28,79,340,517,684][i];
    const record=(time,event,key)=>events.push([Math.round(time),event,key]);
    record(last-3600,"open",null);
    for(let j=0;j<[17,14,13,11,10,9][i];j++) {
      const key=groups[i][j]||++counter;
      const format=types[(key*7+Math.floor(key/7))%5];
      const notes=i!==5 && (j+i)%6===0 ? 0 : (rand()>.53?2:1);
      const reviewed=i===5 || (j+2*i)%4<2 ? notes : Math.max(0,notes-1);
      files.push([key,format,notes,reviewed]);
      const time=last-520-rand()*2700;
      record(time,"import",key);
      for(let n=0;n<notes;n++){
        const draft=time+(last-time-80)*(.08+.62*rand());
        record(draft,"draft",key);
        if (n<reviewed) record(draft+(.1+.89*rand())*(last-draft),"review",key);
      }
    }
    events.sort((a,b)=>b[0]-a[0]);
    if(i===5) events.unshift([last,"preview",null]);
    else if(i===0){
      const key=files.find(f=>f[2]>f[3])[0];
      events.find(e=>e[1]==="draft"&&e[2]===key)[0]=last;
      events.sort((a,b)=>b[0]-a[0]);
    }else if(i===2){
      const key=files.find(f=>f[2]===0)[0];
      events.find(e=>e[1]==="import"&&e[2]===key)[0]=last;
      events.sort((a,b)=>b[0]-a[0]);
    }else events[0][0]=last;
    return {name,files,events};
  });
  return {version:1,at,sessions};
}
function tickDemo(){
  demoTick++;
  if (demoTick>=180) {
    dataset=example(); demoTick=0;
    render();return;
  }
  dataset.at++;
  if(demoTick%6!==0){updateClock();return;}
  const i=[1,2,0,1,0,2][demoTick/6%6],s=dataset.sessions[i];
  const action=["import","draft","review"][Math.floor((demoTick-1)/18)%3];
  let file;
  if(action==="import"){
    file=[100+demoTick,types[demoTick%5],0,0];s.files.unshift(file);
  }else{
    file=s.files.find(f=>stageOf(f)===(action==="draft"?2:1))||s.files[0];
    if(action==="review" && file[3]===file[2]) return;
    file[action==="draft"?2:3]++;
  }
  s.events.unshift([dataset.at,action,file[0]]);
  render();
}

function validate(data){
  const check=(ok,msg)=>{if(!ok)throw new Error(msg||"Unexpected session data. Use a REK session map JSON file.");};
  const pos=n=>Number.isSafeInteger(n)&&n>0;
  check(data?.version===1 && pos(data.at) && data.at<253402300800 &&
    Array.isArray(data.sessions) && (live||data.sessions.length>0) && data.sessions.length<=24);
  if(live)check(pos(data.revision));
  for (const s of data.sessions){
    check(typeof s?.name==="string" && s.name.trim() && Array.from(s.name).length<=240 &&
      Array.isArray(s.files) && s.files.length<=10000 && Array.isArray(s.events) && s.events.length<=5000);
    if(live)check(pos(s.id) && Array.isArray(s.windows) && s.windows.every(w=>pos(w.id) &&
      typeof w.task==="string" && (w.file===null || pos(w.file))) &&
      (s.command===null || (typeof s.command.task==="string" && pos(s.command.at))));
    const seen=new Set();
    for(const f of s.files){
      check(Array.isArray(f) && f.length===4 && pos(f[0]) && !seen.has(f[0]) && types.includes(f[1]) &&
        Number.isSafeInteger(f[2]) && Number.isSafeInteger(f[3]) && f[2]>=f[3] && f[3]>=0 && f[2]<=1e7);
      seen.add(f[0]);
    }
    for(const e of s.events){
      check(Array.isArray(e) && e.length===3 && pos(e[0]) && e[0]<253402300800 &&
         Object.hasOwn(operations,e[1]) && typeof e[1]==="string" && (e[2]===null || seen.has(e[2])));
    }
  }
  return data;
}

function summarize(){
  byFile=new Map();recent=[];edges=[];
  sessions=dataset.sessions.map((s,i)=>{
    const notes=total(s.files,f=>f[2]),done=total(s.files,f=>f[3]);
    const last=s.events[0],age=last?dataset.at-last[0]:Infinity;
    const status=live ? (s.windows.length ? ["Open","green"] : s.command ? ["Recent","violet"] : ["Pinned","gray"]) :
      age>=0 && age<=300 ? ["Active","green"] : notes>done ? ["Waiting","pink"] :
      notes && s.files.every(f=>stageOf(f)===0)?["Reviewed","violet"]:["Idle","gray"];
    for(const f of s.files){
      if(!byFile.has(f[0])) byFile.set(f[0],[]);
      byFile.get(f[0]).push(i);
    }
    for(const [t,event,key] of s.events) recent.push({t,event,key,i});
    return {...s,i,notes,done,last,age,status:status[0],tone:status[1]};
  });
  recent.sort((a,b)=>b.t-a.t);
  for(const s of sessions){
    s.linked=new Map();
    for(const f of s.files){
      const owners=byFile.get(f[0]);
      for(const other of owners) if(s.i!==other) s.linked.set(other,(s.linked.get(other)||0)+1);
      if(!sharedOnly||owners.length>1) edges.push({i:s.i,type:f[1],stage:stageOf(f)});
    }
  }
}

function metric(label,iconName,value,detail){
  return el("div","metric",el("div","metric-label",icon(iconName),label),
    el("div","metric-content",el("strong","",value),detail));
}
function renderMetrics(){
  const files=total(sessions,s=>s.files.length);
  const shared=[...byFile.values()].filter(ids=>ids.length>1).length;
  const notes=total(sessions,s=>s.notes), done=total(sessions,s=>s.done);
  const bar=el("div","strip");
  for(let i=0;i<22;i++)bar.append(el("i",i<Math.round(done*22/notes)?"on":""));
  $("metrics").replaceChildren(
    metric("Sessions","stack",short(sessions.length),el("small","live",live ? count(total(sessions,s=>s.windows.length),"window") : sessions.filter(s=>s.status==="Active").length+" active")),
    metric("Evidence files","files",short(files),el("small","",short(byFile.size)+" unique")),
    metric("Shared files","link",short(shared),el("small","",count(sessions.filter(s=>s.linked.size).length,"session"))),
    metric("Observations","note",short(notes),el("small","attention",short(notes-done)+" drafts")),
    metric("Reviewed","review",percent(done,notes),bar));
}

function spark(events){
  const bins=Array(16).fill(0);
  for(const [t] of events){
    const b=15-Math.floor((dataset.at-t)/150);
    if(b>=0&&b<16) bins[b]++;
  }
  const max=Math.max(...bins,1);
  const graph=svg("svg",{viewBox:"0 0 63 24",class:"spark","aria-hidden":"true",preserveAspectRatio:"none"});
  bins.forEach((n,i)=>{
    const height=1.5+21*n/max;
    svg("rect",{x:i*4,y:23-height,width:2.5,height,rx:.8,fill:"currentColor",opacity:n?.42+.58*n/max:.19},graph);
  });
  return graph;
}
function chooseSession(i){
  selected=i;highlight=null;logLimit=80;
  render();
  const list=$("viewport"),row=$("sessions").children[i];
  const outer=list.getBoundingClientRect(),inner=row.getBoundingClientRect();
  if(inner.top<outer.top||inner.bottom>outer.bottom) list.scrollTop+=inner.top-outer.top-8;
}
function emphasize(match) {
  highlight=highlight===match?null:match;
  render();
}
function nodeMatch(edge){
  if(highlight===null)return edge.i===selected;
  return edge.type===highlight||edge.stage===highlight;
}
function renderNodes(){
  const ports=()=>el("span","port out");
  const sources=$("sessions"),formats=$("formats"),destinations=$("outcomes");
  const tally=new Map();
  for(const e of edges)for(const k of [e.stage,e.type,"S"+e.i])tally.set(k,(tally.get(k)||0)+1);
  $("map").style.minHeight=(sessions.length*58)+"px";
  sources.replaceChildren(...sessions.map((s,i)=>{
    const task=live ? currentTask(s) : s.status==="Active"?({open:"Opened",preview:"Previewed"}[s.last[1]]||operations[s.last[1]][0]):s.status==="Waiting"?count(s.notes-s.done,"draft"):s.status;
    const row=button("node session "+s.tone,sid(i)+" "+s.name+" · "+s.status+" · "+task+" · "+count(s.files.length,"file"),
      i===selected,()=>chooseSession(i),
      el("span","symbol",icon(["box","stack","csv","files","shield","folder"][i%6])),
      el("div","sessiontext",el("b","",s.name),el("small","",sid(i),el("span","",el("span","task",task),el("span","compact",s.status)))),
      spark(s.events),ports());
    if(i!==selected&&!tally.has("S"+i)&&edges.length)row.classList.add("fade");
    return row;
  }));
  const visible=types.filter(k=>tally.has(k));
  if(highlight!==null&&!tally.has(highlight))highlight=null;
  formats.replaceChildren(...visible.map(type=>{
    const node=button("node type",type.toUpperCase()+" · "+count(tally.get(type),"file"),highlight===type,
      ()=>emphasize(type),el("span","port in"),icon(type),el("span","kind",type.toUpperCase()),
      el("b","",short(tally.get(type))),ports());
    node.dataset.type=type;
    return node;
  }));
  destinations.replaceChildren(...outcomes.map(({name,color,icon:pic},i)=>{
    const n=tally.get(i)||0;
    const fill=el("div");
    fill.style.transform="scaleX("+(n/Math.max(1,edges.length))+")";
    const node=button("node outcome "+color,name+" · "+count(n,"file"),highlight===i,
      ()=>emphasize(i),el("span","port in"),el("div","row",icon(pic),name),
      el("div","row",el("strong","",short(n)),el("span","right percent",percent(n,edges.length))),
      el("div","track",fill));
    node.disabled=!n;
    return node;
  }));
  $("empty").hidden=edges.length>0;
  $("empty").textContent=!sessions.length ? "Open a notebook in REK or use the workspace CLI. Sessions will appear here automatically." : sharedOnly?"No shared files across these notebooks.":"No evidence imported yet.";
  $("all").setAttribute("aria-pressed",String(!sharedOnly));
  $("shared").setAttribute("aria-pressed",String(sharedOnly));
  $("shared").disabled=sessions.length<2;
  drawLines();
}
// Render a lane for each file. Bundle repeated routes at high volumes to bound
// DOM work without dropping any files from the counts.
function drawLines(){
  const root=$("lines");
  root.replaceChildren();
  if(!edges.length)return;
  const outer=root.getBoundingClientRect();
  const point=(node,side)=>{
    const box=node.getBoundingClientRect();
    return {x:box[side]-outer.x,y:box.top-outer.y+box.height/2,room:box.height*.64};
  };
  const from=[...$("sessions").children].map(n=>point(n,"right"));
  const middle=new Map([...$("formats").children].map(n=>[n.dataset.type,[point(n,"left"),point(n,"right")]]));
  const to=[...$("outcomes").children].map(n=>point(n,"left"));
  const routes=new Map();
  for(const e of edges){
    const k=e.i+"/"+e.type+"/"+e.stage;
    if(!routes.has(k))routes.set(k,{...e,n:0});
    routes.get(k).n++;
  }
  const strands=[];
  for(const route of routes.values()){
    const lines=Math.min(route.n, edges.length>900?2:12);
    for(let k=0;k<lines;k++)strands.push({...route,k,weight:route.n/lines});
  }
  function spread(nodes, getIndex, order, property){
    const sorted=[...strands].sort(order), bins=new Map();
    for(const item of sorted){
      const group=getIndex(item);
      if(!bins.has(group))bins.set(group,[]);
      bins.get(group).push(item);
    }
    for(const [key,items] of bins) {
      const p=nodes(key);
      items.forEach((item,i)=>{item[property]=[p.x,p.y+((i+.5)/items.length-.5)*p.room];});
    }
  }
  const typeOrder=e=>types.indexOf(e.type);
  spread(i=>from[i],e=>e.i,(a,b)=>typeOrder(a)-typeOrder(b)||a.stage-b.stage,"a");
  spread(k=>middle.get(k)[0],e=>e.type,(a,b)=>a.i-b.i||a.stage-b.stage,"b");
  spread(k=>middle.get(k)[1],e=>e.type,(a,b)=>a.stage-b.stage||a.i-b.i,"c");
  spread(i=>to[i],e=>e.stage,(a,b)=>typeOrder(a)-typeOrder(b)||a.i-b.i,"d");
  const moving=running && (kind==="demo" || (live && connected) || (kind==="watch" && Math.abs(Date.now()/1000-dataset.at)<60))&&!matchMedia("(prefers-reduced-motion: reduce)").matches;
  const styles=getComputedStyle(document.documentElement);
  const opacity=Number(styles.getPropertyValue("--flow-opacity"));
  let particles=0;
  function wire(p,q,item,phase){
    const [x,y]=p,[u,v]=q,delta=u-x;
    const a=.36+((item.k*7+item.i*2+phase)%11)*.022;
    const d="M"+x+","+y+" C"+(x+delta*a)+","+y+" "+(u-delta*.48)+","+v+" "+u+","+v;
    const color="var(--"+outcomes[item.stage].color+")";
    const hot=nodeMatch(item);
    const strength=hot?.97:highlight===null?opacity:.13;
    const width=(hot?1.4:.94)+Math.min(3,Math.log2(item.weight)*.48);
    svg("path",{d,fill:"none",stroke:color,"stroke-opacity":strength,"stroke-width":width},root);
    if(hot&&item.k===0&&particles<32){
      particles++;
      svg("path",{d,fill:"none",stroke:color,"stroke-opacity":.12,"stroke-width":5},root);
      if(moving){
        const dot=svg("circle",{r:2.1,fill:color},root);
        svg("animateMotion",{path:d,dur:(3+(particles%4)*.35)+"s",begin:"-"+(particles*.53)+"s",repeatCount:"indefinite"},dot);
      }
    }
  }
  strands.sort((a,b)=>Number(nodeMatch(a))-Number(nodeMatch(b)));
  for(const e of strands){wire(e.a,e.b,e,0);wire(e.c,e.d,e,1);}
}

function renderDetail(){
  const s=sessions[selected];
  $("counter").textContent=pad(s?selected+1:0)+" / "+pad(sessions.length);
  $("prev").disabled=$("next").disabled=sessions.length<2;
  $("scope").disabled=!s;
  if(!s){
    $("detail").replaceChildren(el("div","waiting",icon("stack"),el("h3","","Waiting for sessions"),
      el("p","","Select a notebook on the map to see its windows, latest action and shared files.")));
    return;
  }
  const state=el("div","row",el("span","section-label","Session "+sid(selected)),el("span","state right "+s.tone,s.status));
  const ref=s.last?.[2]?" · F"+String(s.last[2]).padStart(3,"0"):"";
  const latest=s.last?operations[s.last[1]][0]+ref+" · "+ago(Math.max(s.age,0)):"No recorded activity";
  const identity=el("div","identity",state,el("h3","",s.name),el("div","latest",icon("clock"),latest));
  if(live){
    const list=el("div","windows");
    for(const w of s.windows)
      list.append(el("div","window-task",el("span","mini","W"+pad(w.id)),windowTask(w)));
    if(s.command)list.append(el("div","window-task",el("span","mini","CLI"),s.command.task+" · "+ago(Math.max(dataset.at-s.command.at,0))));
    if(!list.childElementCount)list.append(el("div","window-task","Pinned · no open windows"));
    identity.append(list);
  }
  const shared=s.files.filter(f=>byFile.get(f[0]).length>1).length;
  identity.append(el("div","facts",icon("files"),count(s.files.length,"file"),icon("link"),shared+" shared"));
  const ring=el("div","ring");
  const figure=svg("svg",{viewBox:"0 0 100 100","aria-hidden":true});
  const circle={cx:50,cy:50,r:44,"stroke-width":6,fill:"none",pathLength:100,transform:"rotate(-90 50 50)"};
  svg("circle",{...circle,stroke:"var(--track)"},figure);
  const ratio=s.notes?s.done/s.notes*100:0;
  if(s.notes>s.done)svg("circle",{...circle,stroke:"var(--pink)"},figure);
  if(s.done)svg("circle",{...circle,stroke:"var(--green)","stroke-dasharray":ratio+" 100"},figure);
  ring.append(figure,el("div","center",el("strong","",percent(s.done,s.notes)),"Reviewed"));
  const key=(color,label,num)=>el("div","key "+color,label,el("b","",short(num)));
  const stats=el("div","details-block",el("div","section-label","Observation status"),
    el("div","progress",ring,el("div","keys",key("gray","Total",s.notes),key("green","Reviewed",s.done),key("pink","Draft",s.notes-s.done))));
  const linked=el("div","connections");
  for(const [i,n] of [...s.linked].sort((a,b)=>b[1]-a[1])){
    const other=sessions[i];
    let match=count(n,"file");
    if(live){
      const shared=s.files.find(f=>byFile.get(f[0]).includes(i));
      match=fileRef(shared[0])+(n>1?" +"+(n-1):"");
    }
    linked.append(button("connection "+other.tone,other.name+" · "+n+" shared · "+match,null,()=>chooseSession(i),
      el("span","mini",sid(i)),el("span","name",other.name),el("span","right",match),icon("right")));
  }
  if(!s.linked.size)linked.append(el("div","blank","No matching files in the other sessions."));
  const links=el("div","details-block",el("div","row",el("div","section-label","Linked sessions"),el("span","right section-label",pad(s.linked.size))),linked);
  $("detail").replaceChildren(identity,stats,links);
}

function renderStream(){
  $("scope").replaceChildren(icon("filter"),focusOnly?sid(selected)+" only":"All sessions");
  $("scope").setAttribute("aria-pressed",String(focusOnly));
  const events=focusOnly?recent.filter(e=>e.i===selected):recent;
  const view=events.slice(0,logLimit).map(({i,t,event,key})=>{
    const [name,tone,pic]=operations[event];
    const date=new Date(t*1000).toISOString().replace("T"," ").slice(0,19)+" UTC";
    return button("event "+tone,date+" · "+sessions[i].name+" · "+name,null,()=>chooseSession(i),
      el("time","",clock(t)),el("span","sid",sid(i)),el("span","who",sessions[i].name),
      icon(pic),el("span","action",name),el("span","ref",key?"F"+String(key).padStart(3,"0"):"—"));
  });
  const log=$("log");
  if(!view.length)view.push(el("div","blank","No recorded events."));
  if(events.length>logLimit)view.push(button("more","Show more events",null,()=>{logLimit+=80;renderStream();},"Show more events"));
  log.replaceChildren(...view);
  drawActivity();
}

function drawActivity(){
  const root=$("chart");
  const {width:w,height:h}=root.getBoundingClientRect();
  if(w<100||h<60)return;
  const minutes=Number($("window").value);
  const step=minutes===60?120:60;
  const len=minutes*60/step;
  const start=dataset.at-minutes*60;
  const bins=Array.from({length:len},()=>[0,0,0]);
  for(const {t,event,i} of recent){
    if(focusOnly&&i!==selected)continue;
    const idx=groups.indexOf(event);
    if(t>start&&t<=dataset.at&&idx!==-1)bins[Math.ceil((t-start)/step)-1][idx]++;
  }
  root.replaceChildren();
  const left=24, right=w-15, top=9, bottom=h-22;
  const peak=Math.max(3,Math.ceil(Math.max(...bins.flat())/3)*3);
  const x=i=>left+(right-left)*i/(len-1), y=n=>bottom-(bottom-top)*n/peak;
  const text=(a,b,t,anchor)=>{
    const label=svg("text",{x:a,y:b,fill:"var(--mute)","text-anchor":anchor},root);
    label.textContent=t;
  };
  for(let k=0;k<=3;k++){
    const n=peak*k/3;
    svg("line",{x1:left,x2:right,y1:y(n),y2:y(n),stroke:"var(--line)","stroke-dasharray":k?"3 4":"none"},root);
    text(left-9,y(n)+3,n,"end");
  }
  const ticks=Math.max(3,Math.floor(w/96));
  for(let k=0;k<=ticks;k++){
    const i=Math.round(k*(len-1)/ticks);
    text(x(i),h-3,clock(start+(i+1)*step).slice(0,5),k===0?"start":k===ticks?"end":"middle");
  }
  const defs=svg("defs",{},root);
  for(const [j,group] of groups.entries()){
    const color="var(--"+operations[group][1]+")";
    const grad=svg("linearGradient",{id:"fill"+j,x1:0,y1:0,x2:0,y2:1},defs);
    svg("stop",{offset:"0%","stop-color":color,"stop-opacity":.22},grad);
    svg("stop",{offset:"100%","stop-color":color,"stop-opacity":.01},grad);
    const values=bins.map(v=>v[j]);
    if(!values.some(Boolean))continue;
    let d="M"+left+","+y(values[0]);
    values.slice(1).forEach((n,i)=>{
      const mid=(x(i)+x(i+1))/2;
      d+=" C"+mid+","+y(values[i])+" "+mid+","+y(n)+" "+x(i+1)+","+y(n);
    });
    svg("path",{d:d+"L"+right+","+bottom+"H"+left+"Z",fill:"url(#fill"+j+")"},root);
    svg("path",{d,stroke:color,"stroke-width":1.8,fill:"none"},root);
    svg("circle",{cx:right,cy:y(values.at(-1)),r:3.1,fill:color},root);
  }
  root.setAttribute("aria-label","Last "+minutes+" minutes, "+groups.map((name,i)=>total(bins,b=>b[i])+" "+operations[name][0].toLowerCase()).join(", "));
  const cursor=svg("line",{y1:top,y2:bottom,stroke:"var(--mute)","stroke-dasharray":"3 4",visibility:"hidden"},root);
  plotData={cursor,x,bins,start,step,w,left,right};
  $("tip").hidden=true;
}
$("chart").onpointermove=e=>{
  if(!plotData)return;
  const {cursor,x,bins,start,step,w,left,right}=plotData;
  const px=e.clientX-$("chart").getBoundingClientRect().x;
  const i=Math.min(bins.length-1,Math.max(0,Math.round((px-left)/(right-left)*(bins.length-1))));
  cursor.setAttribute("x1",x(i));cursor.setAttribute("x2",x(i));cursor.setAttribute("visibility","visible");
  const tip=$("tip");
  tip.hidden=false;
  tip.style.left=(x(i)>w*.58?Math.max(0,x(i)-146):x(i)+24)+"px";
  tip.style.top="6px";
  tip.replaceChildren(clock(start+(i+1)*step)+" UTC",...groups.map((op,j)=>
    el("div","key "+operations[op][1],operations[op][0],el("b","",String(bins[i][j])))));
};
$("chart").onpointerleave=()=>{
  $("tip").hidden=true;
  plotData?.cursor.setAttribute("visibility","hidden");
};
function updateClock(){
  const now=Date.now()/1000, lag=Math.floor(now-dataset.at);
  const isStream=kind==="watch";
  const label=live ? (failed?"Reconnecting":connected?"Live · local":"Connecting") : kind==="demo" ? "Demo replay" : isStream ? "Watching file" : "Snapshot";
  $("clock").textContent=live&&!dataset.revision ? "—" : clock(dataset.at)+" UTC";
  $("mode").textContent=running?label:"Paused";
  $("play").hidden=kind==="snapshot";
  document.body.toggleAttribute("data-paused",!running||kind==="snapshot"||(live&&!connected));
  let msg=kind==="demo"?"Fictional notebook activity · 3 min replay":(isStream?"Local file · ":"Snapshot · ")+
    new Date(dataset.at*1000).toISOString().slice(0,10)+" · "+(lag<0?"Check device time":ago(lag));
  if(live)msg="Local notebooks · "+(!running?"Updates paused":failed?"Connection lost":connected?"Updates every second":"Connecting");
  if(sessions?.some(s=>s.truncated))msg+=" · History limited to 5,000 events per session";
  $("message").textContent=msg;
}
function render(){
  const focused=document.activeElement;
  const group=focused.parentElement?.id;
  const pos=group?Array.from(focused.parentElement.children).indexOf(focused):-1;
  const logPos=$("log").scrollTop;
  const linkedPos=$("detail").querySelector(".connections")?.scrollTop||0;
  const linkedFocus=focused.classList.contains("connection")?focused.title:null;
  summarize();updateClock();
  renderMetrics();renderNodes();renderDetail();renderStream();
  $("log").scrollTop=logPos;
  const connections=$("detail").querySelector(".connections");
  if(connections)connections.scrollTop=linkedPos;
  if(linkedFocus)Array.from($("detail").querySelectorAll(".connection")).find(b=>b.title===linkedFocus)?.focus({preventScroll:true});
  if(["sessions","formats","outcomes","log"].includes(group))
    $(group).children[pos]?.focus({preventScroll:true});
}
function changePlay(){
  const name=running?"Pause updates":"Resume updates";
  $("play").title=name;
  $("play").setAttribute("aria-label",name);
  $("play").replaceChildren(icon(running?"pause":"play"));
  updateClock();
  drawLines();
}
function warn(message){
  $("warning").textContent=message;
  $("warning").hidden=!message;
}
function reset(data,source,fileHandle=null,modified=0){
  dataset=data;
  selected=0;logLimit=80;sharedOnly=false;focusOnly=false;highlight=null;
  kind=source;running=true;demoTick=0;handle=fileHandle;stamp=modified;seconds=0;
  $("log").scrollTop=$("viewport").scrollTop=0;
  warn("");
  render();changePlay();
}
async function ingest(file, fileHandle, token, refresh=false){
  if(file.size>12*1024*1024)throw new Error("Choose a snapshot under 12 MiB.");
  const data=validate(JSON.parse(await file.text()));
  if(token!==sourceVersion)return;
  if(refresh){
    if(!running||handle!==fileHandle)return;
    if(data.sessions.length!==sessions.length || data.sessions.some((s,i)=>s.name!==sessions[i].name)){
      throw new Error("Session list changed. Reopen the file to accept this snapshot.");
    }
    dataset=data;stamp=file.lastModified;
    warn("");render();
  }else reset(data,fileHandle?"watch":"snapshot",fileHandle,file.lastModified);
}
async function openData(){
  const token=++sourceVersion;
  $("help").close();
  if(canWatch){
    try{
      const [source]=await window.showOpenFilePicker({types:[{description:"REK session snapshot",accept:{"application/json":[".json"]}}]});
      await ingest(await source.getFile(),source,token);
      return;
    }catch(e){
      if(e.name==="AbortError")return;
      if(e.name!=="SecurityError"&&e.name!=="NotAllowedError"){
        warn("Could not open snapshot. "+e.message);return;
      }
    }
  }
  $("file").click();
}
$("file").onchange=async event=>{
  const [file]=event.target.files;
  event.target.value="";
  if(!file)return;
  try{await ingest(file,null,++sourceVersion);}
  catch(e){warn("Could not open snapshot. "+e.message);}
};
async function refreshLive(){
  if(busy||!running||document.hidden)return;
  busy=true;
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),5000);
  try{
    const response=await fetch("state",{
      cache:"no-store", signal:controller.signal, credentials:"omit",
      headers:{"X-REK-Revision":String(dataset.revision)}
    });
    if(!response.ok)throw new Error(response.status);
    const changed=response.status!==204;
    const next=changed?validate(await response.json()):null;
    if(!running)return;
    const wasConnected=connected;
    const before=Math.floor(dataset.at/60);
    if(changed){
      const current=sessions[selected]?.id;
      selected=next.sessions.findIndex(s=>s.id===current);
      if(selected<0){
        selected=0;focusOnly=false;highlight=null;logLimit=80;
        $("log").scrollTop=$("viewport").scrollTop=0;
      }
      if(next.sessions.length<2)sharedOnly=false;
      dataset=next;
    }else dataset.at=Number(response.headers.get("X-REK-Time"));
    connected=true;failed=false;
    warn(dataset.skipped ? count(dataset.skipped,"notebook")+" omitted. Check notebook access and the 24-session limit." : "");
    if(changed||!wasConnected||Math.floor(dataset.at/60)!==before)render();
    else updateClock();
  }catch(error){
    if(!running)return;
    const wasConnected=connected;
    failed=true;connected=false;
    warn(error.message==="413" ? "Live data exceeds 12 MiB. Close unused notebooks. Retrying automatically." :
      "REK is disconnected. "+(dataset.revision?"Showing the update from "+clock(dataset.at)+" UTC. ":"")+"Retrying automatically. If the monitor restarted, use its new link.");
    updateClock();
    if(wasConnected)drawLines();
  }finally{
    clearTimeout(timer);
    busy=false;
  }
}

async function refresh(){
  if(live)return refreshLive();
  if(!handle||busy||!running)return;
  busy=true;
  const source=handle,token=sourceVersion;
  try{
    const file=await source.getFile();
    if(token===sourceVersion&&file.lastModified!==stamp)await ingest(file,source,token,true);
  }catch(e){
    if(token===sourceVersion)warn("Showing the last valid snapshot. "+e.message);
  }finally{busy=false;}
}
$("play").onclick=()=>{running=!running;changePlay();if(running)refresh();};
$("theme").onclick=()=>{
  const light=document.documentElement.dataset.theme==="dark";
  document.documentElement.dataset.theme=light?"light":"dark";
  const label=light?"Switch to dark theme":"Switch to light theme";
  $("theme").replaceChildren(icon(light?"moon":"sun"));
  $("theme").title=label;$("theme").setAttribute("aria-label",label);
  drawLines();
};
$("fullscreen").hidden=!document.fullscreenEnabled;
$("fullscreen").onclick=async()=>{
  try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen();}
  catch{warn("Full screen is unavailable in this browser.");}
};
document.addEventListener("fullscreenchange",()=>{
  const full=Boolean(document.fullscreenElement);
  $("fullscreen").replaceChildren(icon(full?"shrink":"expand"));
  $("fullscreen").setAttribute("aria-label",full?"Exit full screen":"Full screen");
});
$("prev").onclick=()=>chooseSession((selected+sessions.length-1)%sessions.length);
$("next").onclick=()=>chooseSession((selected+1)%sessions.length);
$("scope").onclick=()=>{focusOnly=!focusOnly;logLimit=80;$("log").scrollTop=0;renderStream();};
$("all").onclick=()=>{sharedOnly=false;highlight=null;render();};
$("shared").onclick=()=>{sharedOnly=true;highlight=null;render();};
$("window").onchange=drawActivity;
$("open").onclick=$("choose").onclick=openData;
$("about").onclick=$("source").onclick=()=>$("help").showModal();
$("close").onclick=()=>$("help").close();
$("demo").onclick=()=>{$("help").close();sourceVersion++;reset(example(),"demo");};
$("support").textContent=canWatch?
  "Open the JSON file to monitor it every two seconds. The clock shows the last snapshot time. All processing stays on your device.":
  "Open the JSON file to load a snapshot. Reopen it to see changes. A browser with local file handles can follow new snapshots automatically.";
document.querySelectorAll("[data-icon]").forEach(n=>n.replaceWith(icon(n.dataset.icon)));
$("legend").append(...["Imported","Drafted","Reviewed"].map((v,i)=>el("span","sample "+["violet","pink","green"][i],v)));
const embedded=$("session-data");
if(live){
  $("open").hidden=$("demo").hidden=$("choose").hidden=true;
  $("source").setAttribute("aria-label","Live connection and map help");
  $("read-mode").textContent="One session represents one notebook. Open means at least one desktop window is connected. The detail panel shows each window’s current view and file number. Recent marks a completed command from the last five minutes.";
  $("use-title").textContent="Automatic local updates";
  $("instructions").textContent="Open or create a notebook with the REK desktop app, or use the workspace CLI on this computer. Each window reports its current view. Only saved notebook actions appear in the event stream.";
  $("example-command").hidden=true;
  $("support").textContent="The map refreshes once a second while visible. Pause freezes this view. Closing the host window or stopping the monitor in the terminal disconnects this page.";
  reset({sessions:[],at:Math.floor(Date.now()/1000),revision:0},"live");
  refreshLive();
  document.addEventListener("visibilitychange",()=>{if(!document.hidden)refreshLive();});
}else if(embedded)reset(validate(JSON.parse(embedded.textContent)),"snapshot");
else reset(example(),"demo");
let scrollFrame;
function pinNodes(){
  const view=$("viewport");
  const height=view.clientHeight;
  for(const lane of [$("formats"),$("outcomes")]){
    lane.style.top=view.scrollTop+"px";
    lane.style.height=height+"px";
  }
  drawLines();
}
$("viewport").onscroll=()=>{cancelAnimationFrame(scrollFrame);scrollFrame=requestAnimationFrame(pinNodes);};
const resize=new ResizeObserver(()=>{pinNodes();drawActivity();});
resize.observe($("map"));resize.observe($("plot"));resize.observe($("viewport"));
setInterval(()=>{
  if(!running||document.hidden||$("help").open)return;
  if(kind==="demo")tickDemo();
  else {
    updateClock();
    if(kind==="watch" && Date.now()/1000-dataset.at>60 && $("lines").querySelector("animateMotion"))drawLines();
    if(live||++seconds%2===0)refresh();
  }
},1000);
