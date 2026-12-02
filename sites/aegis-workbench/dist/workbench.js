const main = document.querySelector('#main');
const STORE = 'aegis.workbench.v1';
const severities = ['critical', 'high', 'medium', 'low', 'info'];
const list = value => Array.isArray(value) ? value : [];
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const state = {mode: 'browser', examples: [], local: [], server: [], query: '', severity: '', revision: 0};
let noticeTimer;
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value !== null && value !== undefined) node.setAttribute(key, String(value));
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined) node.append(child instanceof Node ? child : String(child));
  }
  return node;
}
const box = (cls, ...children) => el('div', {class: cls}, ...children);
const link = (label, href, cls = '') => el('a', {href, class: cls}, label);
const btn = (label, action, cls = '') => el('button', {type:'button', class:cls, onclick:action}, label);
const empty = message => el('p', {class:'empty'}, message);
const pad = (...items) => box('pad stack', ...items);
const panel = (...items) => el('section', {class:'panel'}, ...items);
const head = (title, action) => box('section-head', el('h2', {}, title), action);
const human = value => String(value || '').replaceAll('_', ' ');
const title = i => i.title || list(i.alerts).find(a => a?.rule_name)?.rule_name || 'Correlated incident';
const idOf = b => b.incident.incident_id;
const localBundle = id => state.local.find(b => idOf(b) === id);
const sample = id => state.examples.some(b => idOf(b) === id);
const sev = value => severities.includes(value) ? value : 'info';
const badge = value => el('span', {class:'sev '+sev(value)}, sev(value));
const score = value => Number.isFinite(Number(value)) ? Math.round(Number(value) * 100) : 0;
const pathFor = (i, tab = 'summary') => '#case/'+encodeURIComponent(i.incident_id)+'/'+tab;
function moment(value, full = false) {
  const d = new Date(value);
  if (!value || !Number.isFinite(d.getTime())) return '—';
  return new Intl.DateTimeFormat('en-GB', {timeZone:'UTC', ...(full ? {year:'numeric', month:'short', day:'2-digit'} : {}), hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(d);
}
function announce(message) {
  clearTimeout(noticeTimer);
  document.querySelector('#status').textContent = message;
  noticeTimer = setTimeout(() => {document.querySelector('#status').textContent = '';}, 6500);
}
function validBundle(b) {
  return isObject(b) && b.schema_version===1 && isObject(b.incident) && typeof idOf(b) === 'string' && idOf(b).length > 0 &&
    idOf(b).length < 512 && Array.isArray(b.incident.alerts) && b.incident.alerts.every(isObject) &&
    isObject(b.graph) && Array.isArray(b.graph.nodes) && Array.isArray(b.graph.edges) &&
    [...b.graph.nodes, ...b.graph.edges].every(x => isObject(x) && isObject(x.data)) &&
    list(b.notes).every(isObject) && list(b.timeline).every(isObject);
}
function saveBundles(additions) {
  const byId = new Map(state.local.map(b => [idOf(b),b]));
  for (const b of additions) {
    const prior = byId.get(idOf(b));
    const notes = new Map([...list(prior?.notes), ...list(b.notes)].map(n => [JSON.stringify(n), n]));
    byId.set(idOf(b), {...b, notes:[...notes.values()]});
  }
  const updated = [...byId.values()];
  try { localStorage.setItem(STORE, JSON.stringify(updated)); }
  catch { throw new Error('Browser storage is full or unavailable. Export your case and free space before saving.'); }
  state.local = updated;
}
async function api(path, payload) {
  const opt = {headers:{Accept:'application/json'}, credentials:'same-origin'};
  if (payload !== undefined) {
    opt.method = 'POST'; opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(payload);
  }
  const res = await fetch('/api/v1/'+path, opt);
  const body = res.headers.get('content-type')?.includes('application/json') ? await res.json() : null;
  if (!res.ok || !body) throw new Error(body?.error || 'The engine returned HTTP '+res.status+'.');
  return body;
}
function cases() {
  const entries = state.mode === 'engine' ? state.server : state.examples.map(b => b.incident);
  const byId = new Map(entries.map(i => [i.incident_id,i]));
  state.local.forEach(b => byId.set(idOf(b), b.incident));
  return [...byId.values()].sort((a,b) => (b.score - a.score) || String(a.incident_id).localeCompare(String(b.incident_id)));
}
async function getBundle(id) {
  const local = localBundle(id);
  if (local) return local;
  if (state.mode === 'engine') return api('cases/'+encodeURIComponent(id));
  const b = state.examples.find(b => idOf(b) === id);
  if (!b) throw new Error('This case is unavailable in this browser workspace.');
  return b;
}
function metric(label,value,color,unit='') {
  return box('metric',box('key',el('i',{class:'dot '+color}),label),box('value',value,unit ? el('small',{},' '+unit) : ''));
}
function lead(text, description, action) {
  return box('lead',box('',el('h1',{},text),el('p',{class:'sub'},description)),action);
}
function facts(pairs) {
  return el('dl',{class:'facts'}, ...pairs.flatMap(([k,v]) => [el('dt',{},k),el('dd',{},v || '—')]));
}
function tagList(items) { return box('tags',...list(items).map(s => el('span',{class:'tag'},human(s)))); }
function dataTable(rows) {
  if (!rows.length) return empty('No incidents match this view.');
  const tbody = el('tbody');
  for (const i of rows) {
    const h = list(i.hosts);
    tbody.append(el('tr',{},
      el('td',{},link(title(i),pathFor(i)),el('small',{}, (sample(i.incident_id) ? 'SAMPLE · ' : '')+i.incident_id.slice(0,12))),
      el('td',{},badge(i.severity)),el('td',{class:'mono right'},score(i.score)),
      el('td',{},h[0] || '—',h.length > 1 ? ' +'+(h.length-1) : ''),
      el('td',{class:'mono right'},i.alert_count ?? list(i.alerts).length)));
  }
  return box('table-wrap',el('table',{},el('thead',{},el('tr',{},
    ...['Incident','Severity','Risk','Host','Alerts'].map((x,i)=>el('th',{scope:'col',class:[2,4].includes(i)?'right':''},x)))),tbody));
}
function queue() {
  const search = el('input',{type:'search',placeholder:'Search cases, hosts or techniques', 'aria-label':'Search cases',value:state.query});
  const select = el('select',{'aria-label':'Filter by severity'},el('option',{value:''},'All severities'),...severities.map(x=>el('option',{value:x},human(x))));
  select.value = state.severity;
  const body = box('');
  function filter() {
    state.query = search.value; state.severity = select.value;
    const q = state.query.trim().toLowerCase();
    const rows = cases().filter(i => (!state.severity || i.severity === state.severity) && [i.incident_id,title(i),...list(i.hosts),...list(i.techniques),...list(i.users)].some(v => String(v).toLowerCase().includes(q)));
    body.replaceChildren(dataTable(rows));
  }
  search.oninput = filter; select.onchange = filter; filter();
  main.replaceChildren(lead('Incident queue','Search and inspect correlated cases.',link('Import data','#import','button primary')),
    panel(box('filters',search,select),body));
}
function recordsFor(edge) { return list(edge.evidence_records || edge.evidence); }
function graphView(bundle,onPick,selected=0) {
  const wrap = box('network');
  const edges = list(bundle.graph?.edges).map(x=>x.data).filter(Boolean);
  if (!edges.length) return box('network',empty('No relationships were retained in this graph.'));
  let chosen = edges.slice(0,8).map((e,i)=>({e,i}));
  if (edges[selected]?.link_type==='observed_process_creation') {
    chosen = [{e:edges[selected],i:selected}];
    const included=new Set([selected]), connected=new Set([edges[selected].source,edges[selected].target]);
    for (let previous=0; previous!==chosen.length && chosen.length<8;) {
      previous=chosen.length;
      for (const [i,e] of edges.entries()) {
        if (e.link_type!=='observed_process_creation' || included.has(i) || !(connected.has(e.source)||connected.has(e.target))) continue;
        included.add(i);connected.add(e.source);connected.add(e.target);chosen.push({e,i});
        if (chosen.length===8) break;
      }
    }
  } else if (selected >= chosen.length && edges[selected]) chosen[chosen.length-1] = {e:edges[selected],i:selected};
  const ids = [...new Set(chosen.flatMap(({e})=>[e.source,e.target]))];
  const nodes = new Map(list(bundle.graph.nodes).map(n=>[n.data.id,n.data]));
  const sv = (tag,attrs={}) => {
    const n = document.createElementNS('http://www.w3.org/2000/svg',tag);
    Object.entries(attrs).forEach(([k,v])=>n.setAttribute(k,v)); return n;
  };
  const svg = sv('svg',{viewBox:'0 0 480 220',role:'group','aria-label':'Evidence relationships'});
  // Place high-degree entities at the center of the map. Keep the layout deterministic across refreshes.
  const degree = id => chosen.filter(({e})=>e.source===id || e.target===id).length;
  ids.sort((a,b)=>degree(b)-degree(a) || String(a).localeCompare(String(b)));
  const slots = new Map(ids.map((id,n)=>{
    if (n===0) return [id,[228,106]];
    const angle = (n-1)*2*Math.PI/Math.max(ids.length-1,1)-0.55;
    return [id,[228+156*Math.cos(angle),106+74*Math.sin(angle)]];
  }));
  for (const {e,i} of chosen) {
    const [x,y]=slots.get(e.source), [u,v]=slots.get(e.target);
    const d = e.source === e.target ? 'M'+x+' '+y+' q-40 -55 0 -22 q24 17 0 22' : 'M'+x+' '+y+' L'+u+' '+v;
    const g=sv('g',{class:'netedge'+(i===selected?' selected':''),tabindex:0,role:'button','aria-label':'Inspect '+human(e.link_type || e.label)+' relationship from '+e.source+' to '+e.target});
    const evidence = recordsFor(e);
    const inferred = evidence.some(r => /inferred|contextual/.test(r.evidence_type));
    g.append(sv('path',{d,fill:'none',stroke:inferred?'#e2af7b':'#86bea7','stroke-width':1.7,'stroke-dasharray':inferred?'5 3':'none'}),sv('path',{d,fill:'none',stroke:'transparent','stroke-width':15}));
    if (e.link_type==='observed_process_creation') {
      const angle=Math.atan2(v-y,u-x)*180/Math.PI;
      g.append(sv('path',{d:'M-5 -4 L2 0 L-5 4',fill:'none',stroke:'#86bea7','stroke-width':2,
        transform:'translate('+((x+u)/2)+' '+((y+v)/2)+') rotate('+angle+')'}));
    }
    g.onclick=()=>onPick(i); g.onkeydown=ev=>{if(['Enter',' '].includes(ev.key)){ev.preventDefault();onPick(i);}};svg.append(g);
  }
  for (const [id,[x,y]] of slots) {
    const n=nodes.get(id) || {label:id,type:'entity'};
    const colour = ({host:'#b0edd1',process:'#8dcfe3',user:'#c6b6f0',logon_session:'#edc693',ip:'#eab184'})[n.type] || '#b1c8d4';
    const label = String(n.label || id).split('|').at(-1);
    const caption = label.length>17 ? label.slice(0,14)+'…' : label;
    const group=sv('g',{'pointer-events':'none'}), tooltip=sv('title');tooltip.textContent=n.label || id;
    const mark=sv('text',{x,y:y+4,'text-anchor':'middle',fill:colour,'font-size':11,'font-family':'monospace'});
    mark.textContent=({host:'H',process:'P',user:'U',logon_session:'S',network_session:'N',ip:'IP'})[n.type] || 'E';
    const text=sv('text',{x,y:y+26,'text-anchor':'middle',class:'netlabel'});text.textContent=caption;
    group.append(tooltip,sv('circle',{cx:x,cy:y,r:16,fill:'#10262c',stroke:colour,'stroke-width':1.3}),sv('circle',{cx:x,cy:y,r:12,fill:'#20363d'}),mark,text);svg.append(group);
  }
  wrap.append(svg);return wrap;
}
async function overview(revision) {
  const all=cases(), total=all.reduce((n,i)=>n+(i.alert_count??list(i.alerts).length),0);
  const feature = panel(empty('Loading highest-risk case…'));
  const rows = panel(head('Incident queue',link('View all →','#cases','linkbtn')),dataTable(all.slice(0,5)));
  const metrics=box('metrics',metric('Incidents',all.length,'mint'),metric('High & critical',all.filter(i=>['high','critical'].includes(i.severity)).length,'amber'),metric('Correlated alerts',total,''),metric('Affected hosts',new Set(all.flatMap(i=>list(i.hosts))).size,'violet'));
  main.replaceChildren(lead('Investigation overview','Case activity and evidence across your workspace.',link('＋ Import data','#import','button primary')),metrics,feature,rows);
  if (!all.length) {feature.replaceChildren(head('Start an investigation'),pad(el('p',{class:'hint'},'Replay alerts or load the synthetic example set to create your first cases.'),link('Open import workspace →','#import','linkbtn')));return;}
  const b=await getBundle(all[0].incident_id);
  if (state.revision!==revision) return;
  const i=b.incident;
  feature.replaceChildren(head('Priority investigation',sample(i.incident_id)?el('span',{class:'sample'},'Synthetic sample'):null),
    box('feature',graphView(b, n=>{location.hash=pathFor(i,'evidence')+'/'+n;}),box('feature-details',badge(i.severity),el('h3',{},title(i)),el('p',{},list(i.hosts).join(' · ') || 'No host recorded'),tagList(list(i.techniques).slice(0,4)),link('Investigate case →',pathFor(i),'linkbtn'))),
    box('graph-caption','Evidence map · '+list(b.graph.edges).length+' relationships · Select a link to inspect its provenance.'));
}
function timeline(b) {
  const alerts = new Map(list(b.incident.alerts).map(a=>[a.alert_id,a]));
  const entries = list(b.timeline).length ? b.timeline : list(b.incident.alerts);
  return panel(head('Event timeline',el('small',{},'UTC')),entries.length ? box('',
    ...entries.map(event=>{
      const source=alerts.get(event.alert_id)||event;
      return box('row-item record',box('line',el('strong',{},event.rule_name || 'Source record'),badge(event.severity)),
        el('small',{class:'mono'},moment(event.timestamp,true)+' · '+(source.hostname || '')+' · '+(event.alert_id || '')),
        el('details',{},el('summary',{},'Inspect source record'),el('pre',{},JSON.stringify(source,null,2))));
    })) : empty('No source records are attached.'));
}
function evidence(b,index,selectEdge) {
  const all=list(b.graph.edges).map(e=>e.data);
  if (!all.length) return panel(head('Evidence map'),empty('No relationship evidence is attached to this case.'));
  index=Math.max(0,Math.min(index || 0,all.length-1));
  const current=all[index], records=recordsFor(current);
  const nodes=new Map(list(b.graph.nodes).map(n=>[n.data.id,n.data.label || n.data.id]));
  const label=id=>nodes.get(id)||id;
  const byId=new Map(list(b.incident.alerts).map(a=>[a.alert_id,a]));
  const select = el('select',{'aria-label':'Relationship to inspect',class:'wide',onchange:ev=>selectEdge(Number(ev.target.value))},...all.map((e,n)=>el('option',{value:n},(n+1)+'. '+human(e.link_type || e.label || 'Relationship')+' · '+label(e.source)+' → '+label(e.target))));
  select.value=String(index);
  const proofs=records.map(rec=>{
    const ids=[...new Set([...list(rec.alert_ids), rec.source_alert_id, rec.target_alert_id].filter(Boolean))];
    return box('row-item record',el('strong',{},human(rec.evidence_type || current.link_type || 'Association')),el('p',{class:'sub'},rec.reason || 'No reason recorded.'),facts([
      ['Confidence',rec.confidence == null ? '—' : score(rec.confidence)+'%'],
      ['Time difference',rec.timestamp_delta_seconds == null ? '—' : rec.timestamp_delta_seconds+' s'],
    ]),rec.supporting_record ? el('details',{open:true},el('summary',{},'Sysmon Event 1 · '+rec.supporting_record.source+' · '+rec.supporting_record.source_record_id),
      el('p',{},list(rec.merge_witnesses).length?'Supports alert grouping':'Process tree context'),
      el('pre',{},JSON.stringify(rec.supporting_record,null,2))) : null,
      ...ids.map(id=>el('details',{},el('summary',{},'Source record · '+id),el('pre',{},JSON.stringify(byId.get(id)||{alert_id:id},null,2)))));
  });
  const firstCreation=all.findIndex(e=>e.link_type==='observed_process_creation');
  const tree=current.link_type==='observed_process_creation';
  return box('grid2',panel(head('Evidence map',firstCreation>=0 && !tree ? btn('Inspect process tree',()=>selectEdge(firstCreation),'linkbtn') : null),
    graphView(b,selectEdge,index),box('graph-caption',tree?'Arrows point from parent to child. Select an edge to inspect its creation record.':'Showing '+Math.min(8,all.length)+' of '+all.length+' relationships. Choose any link below.'),pad(select)),
    panel(head('Relationship evidence'),pad(facts([['From',label(current.source)],['To',label(current.target)],['Relationship',human(current.link_type || current.label)]])),
    ...(proofs.length ? proofs : [empty('This bundle contains an entity association without a supporting evidence record.')])));
}
function summary(b) {
  const i=b.incident, factors=Object.entries(i.score_factors || {});
  const inferred = list(b.graph.edges).map(e=>e.data).filter(e=>recordsFor(e).some(rec=>rec.evidence_type==="inferred_association"));
  const labels=new Map(list(b.graph.nodes).map(n=>[n.data.id,n.data.label||n.data.id]));
  return box('grid2',panel(head('Investigation scope'),pad(facts([
    ['Observed hosts',list(i.hosts).join(', ')],['Observed accounts',list(i.users).join(', ')],['Inferred relationships',inferred.map(e=>(labels.get(e.source)||e.source)+' ↔ '+(labels.get(e.target)||e.target)).join(', ')||'None'],['Started',moment(i.start_time,true)],['Last event',moment(i.end_time,true)],
    ['ATT&CK tactics',tagList(i.tactics)],['Techniques',tagList(i.techniques)],['Response plans',list(i.playbook_recommendations).join(', ')],
  ]))),panel(head('Risk assessment'),pad(box('line',el('strong',{},score(i.score)+' / 100'),badge(i.severity)),
    ...(factors.length ? [facts(factors.map(([name,value])=>[human(name),Math.round(Number(value)*1000)/10+' points']))] : [el('p',{class:'hint'},'This bundle contains the aggregate incident score.')]))));
}
function notes(b) {
  const items = list(b.notes), feedback=el('p',{class:'notice',role:'status'}), field=el('textarea',{required:'',maxlength:'4000',placeholder:'Record findings or an investigation decision…'});
  const form=el('form',{class:'pad stack'},el('label',{class:'form-label'},'Add a case note',field),box('actions',el('button',{type:'submit',class:'primary'},'Save note')),feedback);
  form.onsubmit=async ev=>{
    ev.preventDefault();const message=field.value.trim();if(!message)return;
    const submit=form.querySelector('button');submit.disabled=true;
    try{
      if (isServerBundle(b)) await api('cases/'+encodeURIComponent(idOf(b))+'/notes',{message});
      else saveBundles([{...b,notes:[...items,{message,actor:'Browser analyst',created_at:new Date().toISOString()}]}]);
      announce('Case note saved.');await render();
    }catch(err){feedback.textContent=err.message;}finally{submit.disabled=false;}
  };
  return panel(head('Investigation notes',el('small',{},String(items.length))),
    ...items.map(n=>box('row-item',el('p',{class:'note'},n.message),el('small',{},(n.actor || n.author || 'Analyst')+' · '+moment(n.created_at||n.timestamp,true)))),form);
}
function isServerBundle(b) {
  return state.mode === 'engine' && !localBundle(idOf(b));
}
function download(obj,name) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'}));
  const a=el('a',{href:url,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);
}
function redactedSummary(b) {
  const i=b.incident;
  return {schema_version:1,redacted:true,score:Math.min(1,Math.max(0,Number(i.score)||0)),severity:sev(i.severity),
    alert_count:list(i.alerts).length,host_count:list(i.hosts).length,account_count:list(i.users).length,
    techniques:list(i.techniques).filter(t=>typeof t==="string" && /^T\d{4}(?:\.\d{3})?$/.test(t))};
}
async function exportCase(b,redacted) {
  try{
    const obj=isServerBundle(b) ? await api('cases/'+encodeURIComponent(idOf(b))+'/export'+(redacted?'?redact=1':'')) : redacted ? redactedSummary(b) : b;
    download(obj,redacted?'aegis-redacted-summary.json':'aegis-case.json');announce('Export ready.');
  }catch(err){announce(err.message);}
}
async function revisionView(bundle) {
  const base='cases/'+encodeURIComponent(idOf(bundle));
  let after=0;
  const history=[];
  while(true) {
    const page=await api(base+'/revisions?after='+after);
    history.push(...page.events);
    if(page.events.length<100)break;
    after=page.next_cursor;
  }
  const rows=history.reverse().map(event=>{
    const d=event.delta;
    return el('details',{class:'record'},el('summary',{},'Revision '+event.revision+' · '+human(event.kind)+' · '+moment(event.created_at,true)),
      el('p',{},d.added_alert_ids.length+' alerts added, '+d.removed_alert_ids.length+' removed.'),
      el('pre',{},JSON.stringify(d,null,2)),link('Download revision','/api/v1/'+base+'/export?revision='+event.revision,'linkbtn'));
  });
  const observations=list(bundle.incident.entity_context).map(o=>box('row-item',
    el('strong',{},o.entity_id+' · '+o.attribute),el('p',{},o.value),el('small',{},o.source+' · '+moment(o.observed_at,true))));
  return box('grid2',panel(head('Investigation revisions'),pad(...rows)),
    panel(head('Entity context'),pad(...(observations.length?observations:[empty('No sourced observations recorded.')]))));
}
async function detail(id,tab,index,rev) {
  main.replaceChildren(el('p',{class:'loading'},'Loading case…'));
  const b=await getBundle(id);if(state.revision!==rev)return;
  const i=b.incident;
  const tabs={summary:'Summary',evidence:'Evidence map',timeline:'Timeline',notes:'Notes'};
  if(isServerBundle(b))tabs.revisions='Revisions';
  const useTab=Object.hasOwn(tabs,tab)?tab:'summary';
  const pane= useTab === 'revisions' ? await revisionView(b) : useTab === 'evidence' ? evidence(b,index,n=>{location.hash=pathFor(i,'evidence')+'/'+n;}) : useTab === 'timeline'?timeline(b):useTab==='notes'?notes(b):summary(b);
  if(state.revision!==rev)return;
  const tabbar=el('div',{class:'tabs','aria-label':'Case sections'},...Object.entries(tabs).map(([key,label])=>el('a',{class:'case-tab'+(key===useTab?' active':''),href:pathFor(i,key),'aria-current':key===useTab?'page':null},label)));
  main.replaceChildren(link('← Incident queue','#cases','case-back'),lead(title(i),(sample(id)?'Synthetic sample · ':'')+i.incident_id),
    box('actions',btn('Export case',()=>exportCase(b,false)),btn('Export redacted summary',()=>exportCase(b,true))),tabbar,pane);
}
function parseInput(text) {
  const data=text.trim();
  if (!data) throw new Error('Choose a file or paste JSON first.');
  try {return JSON.parse(data);}
  catch{
    const rows=data.split(/\r?\n/).filter(x=>x.trim());
    return rows.map((line,i)=>{try{return JSON.parse(line);}catch{throw new Error('Invalid JSON at line '+(i+1)+'.');}});
  }
}
function browserReplay(records,inputKind) {
  return new Promise((resolve,reject)=>{
    const worker=new Worker(new URL('./replay-worker.js',import.meta.url));
    const timeout=setTimeout(()=>finish(new Error('The browser engine timed out. Retry on a stable connection or open the local workbench.')),180000);
    function finish(error,value){clearTimeout(timeout);worker.terminate();if(error)reject(error);else resolve(value);}
    worker.onmessage=ev=>{
      if(ev.data?.error)finish(new Error(ev.data.error));else if(Array.isArray(ev.data?.bundles))finish(null,ev.data);
    };
    worker.onerror=()=>finish(new Error('The browser engine could not load. Check your connection or replay through the local workbench.'));
    worker.postMessage({alerts:records,input_kind:inputKind});
  });
}
function importPage() {
  const form=el('form',{class:'pad stack'});
  const file=el('input',{type:'file',accept:'.json,.jsonl,.ndjson,application/json'});
  const paste=el('textarea',{placeholder:'Paste a case bundle, an alert array or JSON Lines here',rows:'5','aria-label':'Paste JSON data'});
  const kind=el('select',{'aria-label':'Record type'},el('option',{value:'alerts'},'Normalized alerts'),el('option',{value:'events'},'Windows events · evaluate Sigma rules'));
  const action=el('button',{type:'submit',class:'primary'},'Import data');
  const response=el('div',{class:'stack','aria-live':'polite'});
  const example=btn('Load example incidents',()=>run(true));
  const server=state.mode==='engine';
  form.append(el('label',{class:'form-label'},'Record type',kind),el('label',{class:'upload form-label'},'Choose a JSON or JSONL file',file),el('label',{class:'form-label'},'Or paste data',paste),box('actions',action),response);
  form.onsubmit=ev=>{ev.preventDefault();run(false);};
  async function run(examples) {
    action.disabled=true;example.disabled=true;
    const report=(msg,cls='notice')=>response.replaceChildren(el('p',{class:cls},msg));
    try{
      let data;
      if(examples){
        if(!state.examples.length)throw new Error('The example dataset could not be loaded.');
        data=state.examples.flatMap(b=>b.incident.alerts);
      }else{
        if(file.files[0]?.size>8*1024*1024 || paste.value.length>8*1024*1024)throw new Error('Select a file under 8 MB or import smaller batches.');
        data=parseInput(file.files.length?await file.files[0].text():paste.value);
      }
      if(data?.redacted)throw new Error('A redacted summary contains aggregate counts. Import the full case bundle to review its evidence.');
      if(data?.incident || (Array.isArray(data) && data.some(b=>b?.incident))){
        const bundles=Array.isArray(data)?data:[data];
        if(!bundles.every(validBundle))throw new Error('The case bundle must include an incident ID, alerts, graph nodes and graph edges.');
        if(server && bundles.some(b=>state.server.some(i=>i.incident_id===idOf(b))))throw new Error('A case with this ID already exists in the engine. Open it from the incident queue.');
        // Preserve local investigation notes when reimporting an existing case snapshot.
        const merged=bundles.map(b=>{const previous=localBundle(idOf(b));if(!previous)return b;
          const allNotes=new Map([...list(b.notes),...list(previous.notes)].map(n=>[JSON.stringify(n),n]));return {...b,notes:[...allNotes.values()]};});
        saveBundles(merged);report('Imported '+bundles.length+' case bundle(s) into this browser.');
        response.append(link('Open first case →',pathFor(bundles[0].incident),'linkbtn'));return;
      }
      if(data?.records && data.schema_version!==1)throw new Error('Unsupported replay schema version.');
      const records=Array.isArray(data)?data:data?.records??data?.alerts??[data];
      const inputKind=examples?'alerts':kind.value;
      if (!records.length || !records.every(isObject)) throw new Error('Supply one or more JSON alert objects.');
      report(server?'Replaying records in the local engine…':'Loading the Python correlation engine in your browser…');
      const result=server?await api('replays',{alerts:records,input_kind:inputKind}):await browserReplay(records,inputKind);
      let resultCases;
      if(server){state.server=list((await api('cases')).incidents);resultCases=list(result.incidents);}
      else{
        const built=list(result.bundles);if(!built.every(validBundle))throw new Error('The replay returned an invalid case bundle.');
        const merged=built.map(b=>({...b,notes:localBundle(idOf(b))?.notes||b.notes||[]}));
        saveBundles(merged);resultCases=built.map(b=>b.incident);
      }
      const rejected=list(result.rejected);
      report('Replay finished. '+resultCases.length+' incident(s), '+rejected.length+' rejected record(s).');
      if(rejected.length)response.append(el('details',{},el('summary',{},'Review rejected records'),el('pre',{},JSON.stringify(rejected,null,2))));
      if(resultCases.length)response.append(link('Investigate first case →',pathFor(resultCases[0]),'linkbtn'));
    }catch(err){report(err.message || 'Import failed.','notice error');}finally{action.disabled=false;example.disabled=false;}
  }
  const modeDescription=server?'The connected Python engine saves replayed cases in its case store. Imported case bundles are saved in this browser.':'The Python engine downloads on first replay and processes alerts in this browser. Cases and notes are saved on this device.';
  main.replaceChildren(lead('Import data','Replay normalized alerts or open an exported investigation.'),
    box('grid2',panel(head('Import workspace'),form),box('',panel(head('Workspace storage'),pad(el('p',{class:'hint'},modeDescription),
    server?link('Open operations console','/dashboard','linkbtn'):link('Open local workbench ↗','http://127.0.0.1:5000/workbench/','linkbtn'))),
    panel(head('Example incidents'),pad(el('p',{class:'hint'},'Investigate synthetic Windows identity and process activity alongside a routine administrative session.'),example)))));
}
async function render() {
  const rev=++state.revision;
  const [page,a,b,c]=location.hash.slice(1).split('/');
  const active=page==='case'?'cases':page || 'overview';
  const label=({overview:'Overview',cases:'Incident queue',import:'Import data'})[active]||'Overview';
  document.querySelector('#breadcrumb').textContent=page==='case'?'Investigation':label;
  document.title=(page==='case'?'Investigation':label)+' · AEGIS';
  document.querySelectorAll('nav a').forEach(n=>{if(n.hash==='#'+active)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current');});
  try{
    if(page==='case')await detail(decodeURIComponent(a||''),b,Number(c)||0,rev);
    else if(page==='cases')queue();
    else if(page==='import')importPage();
    else await overview(rev);
  }catch(err){if(state.revision===rev)main.replaceChildren(lead('Workspace unavailable',err.message),link('Return to overview','#overview','button'));}
}
async function start() {
  try{state.local=list(JSON.parse(localStorage.getItem(STORE)||'[]')).filter(validBundle);}catch{announce('Saved browser cases could not be read.');}
  const errors=[];
  try{
    const r=await fetch(new URL('./samples.json',import.meta.url));if(!r.ok)throw Error();
    state.examples=list(await r.json()).filter(validBundle);
  }catch{errors.push('Example cases could not be loaded.');}
  if (location.pathname.startsWith('/workbench/')) {
    try{const r=await api('cases');if(!Array.isArray(r.incidents))throw new Error('Invalid response from the case store.');state.server=r.incidents;state.mode='engine';}
    catch(err){errors.push('Case store unavailable. '+err.message+' Browser storage is active.');}
  }
  if(state.mode==='engine') document.querySelector('nav').append(
    link('Compare rule versions','/rule-comparison'), link('Metrics','/metrics'));
  document.querySelector('#mode').textContent=state.mode==='engine'?'Engine connected':'Browser workspace';
  document.querySelector('#storage-mode').textContent=state.mode==='engine'?'Local case store':'Saved on this device';
  window.addEventListener('hashchange',()=>{render();main.focus({preventScroll:true});window.scrollTo(0,0);});
  await render();if(errors.length)announce(errors.join(' '));
}
start();
