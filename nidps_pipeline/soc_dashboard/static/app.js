import * as THREE from "/static/vendor/three.module.js";

const DEFAULTS={every:10,motion:!matchMedia('(prefers-reduced-motion: reduce)').matches};
const store={get(){try{return JSON.parse(localStorage.getItem('dg-soc-settings-v1'))||{}}catch{return{}}},set(v){try{localStorage.setItem('dg-soc-settings-v1',JSON.stringify(v))}catch{}}};
const cfg={...DEFAULTS,...store.get()};
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc=v=>String(v??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num=v=>Number.isFinite(v)?v.toLocaleString():'—';
const pct=v=>Number.isFinite(v)?(v*100).toFixed(1)+'%':'—';
const ROLE_LABELS={tier1:'Junior SOC Analyst',tier2:'Expert SOC Analyst',tier3:'SOC Manager'};
const roleLabel=role=>ROLE_LABELS[role]||'SOC Analyst';
const clock=t=>{const d=new Date(t??NaN);if(isNaN(d))return String(t??'—');const hm=d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});return document.getElementById('window').value==='7d'?d.toLocaleDateString([],{day:'numeric',month:'short'})+' '+hm:hm};
const SEV={critical:['◆','--critical'],high:['▲','--high'],medium:['■','--medium'],low:['●','--low']};
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const sev=s=>Object.hasOwn(SEV,s??'')?`<span class="sev"><i style="color:var(${SEV[s][1]})">${SEV[s][0]}</i>${s}</span>`:'—';
const isThreat=d=>d.verdict&&d.verdict!=='benign';
const WINDOWS={'1h':1,'6h':6,'24h':24,'7d':168};
let page=0, data=empty(), sort={key:'time',dir:-1};
let logState={items:[],total:0,limit:50,offset:0,retentionDays:null},logError=null;
let auth={csrf:null,user:null,required:false,loginMode:'none'};
let credentialPending=null;
let pushSocket=null,pushRetryTimer=null,pushRefreshTimer=null,pushRetryMs=1000,pushConnected=false;
const throughputSamples=new Map();
let readinessSnapshot=null,readinessLoadedAt=0;
function empty(){return{sensor:undefined,totals:{},timeline:[],decisions:[],services:[],rules:[],model:{},user:{},mitre:[],origins:[],cases:[],analystAccounts:[],analystAccountsError:null,health:null}}
const stamp=t=>{const x=new Date(t??NaN).getTime();return Number.isFinite(x)?x:0};
const when=t=>stamp(t)?new Date(t).toLocaleString():'—';

/* ---------- loading ---------- */
let loadSeq=0;
async function requestJSON(path,options={}){
  const headers=new Headers(options.headers||{}),method=(options.method||'GET').toUpperCase();
  if(options.body&&!headers.has('Content-Type'))headers.set('Content-Type','application/json');
  if(!['GET','HEAD','OPTIONS'].includes(method)&&auth.csrf)headers.set('X-CSRF-Token',auth.csrf);
  const response=await fetch(path,{...options,method,headers,credentials:'same-origin',signal:options.signal||AbortSignal.timeout(10000)});
  let payload={};
  try{payload=await response.json()}catch{}
  if(!response.ok){const error=new Error(payload.detail||`HTTP ${response.status}`);error.status=response.status;throw error}
  return payload;
}
function setAuthScreen(session,error){
  auth.required=!!session.auth_required;
  auth.loginMode=session.login_mode||'none';
  auth.user=session.user||null;
  auth.csrf=session.csrf_token||null;
  const gate=$('#authGate'),layout=$('#appLayout');
  if(session.authenticated||!auth.required){gate.hidden=true;gate.classList.add('hidden');layout.classList.remove('hidden');$('#logoutButton').hidden=!session.authenticated;return false}
  gate.hidden=false;layout.classList.add('hidden');gate.classList.remove('hidden');
  const setup=auth.loginMode==='local_manager'&&!!session.setup_required;
  $('#setupForm').hidden=!setup;$('#loginForm').hidden=setup||auth.loginMode!=='local_manager';
  $('#entraLogin').hidden=auth.loginMode!=='entra';
  $('#authError').hidden=true;$('#authRetry').hidden=true;
  $('#authTitle').textContent=setup?'Create SOC Manager account':auth.loginMode==='entra'?'Organization sign in':'SOC account sign in';
  $('#authDescription').textContent=setup?'Create the first local Manager account for this dashboard.':auth.loginMode==='entra'?'Continue with your organization identity provider.':'Sign in with your assigned SOC account.';
  if(error){
    const form=setup?$('#setupForm'):auth.loginMode==='local_manager'?$('#loginForm'):null;
    const errorNode=form?.querySelector('.auth-error')||$('#authError');
    errorNode.textContent=error;errorNode.hidden=false;
    if(!form)$('#authRetry').hidden=false;
  }
  return true;
}
async function initializeAuth(error){
  try{
    const session=await requestJSON('/api/session');
    if(setAuthScreen(session,error))return;
    $('#userName').textContent=auth.user?`${auth.user.name} · ${roleLabel(auth.user.role)}`:'Local session';
    renderNavigation();
    $('#logoutButton').hidden=!session.authenticated;
    startDashboard();
  }catch(e){
    setAuthScreen({auth_required:true,login_mode:'none',setup_required:false},`Unable to read authentication session: ${e.message}`);
  }
}
async function submitAuth(form,path){
  const errorNode=form.querySelector('.auth-error');errorNode.hidden=true;
  const body=Object.fromEntries(new FormData(form).entries());
  const isSetup=path==='/auth/local-setup',offerCredentials=isSetup&&body.download_credentials==='on';
  delete body.download_credentials;
  try{
    const result=await requestJSON(path,{method:'POST',body:JSON.stringify(body)});
    form.reset();
    if(offerCredentials){
      credentialPending={username:String(body.username).trim(),password:String(body.password)};
      auth={csrf:result.csrf_token||null,user:result.user||null,required:true,loginMode:'local_manager'};
      $('#setupForm').hidden=true;$('#loginForm').hidden=true;$('#entraLogin').hidden=true;
      $('#authTitle').textContent='Manager account created';
      $('#authDescription').textContent='Your account is ready. Download the optional file or continue without it.';
      $('#credentialPrompt').hidden=false;
      return;
    }
    await initializeAuth();
  }catch(e){errorNode.textContent=e.message;errorNode.hidden=false}
}
$('#setupForm').addEventListener('submit',e=>{e.preventDefault();submitAuth(e.currentTarget,'/auth/local-setup')});
$('#loginForm').addEventListener('submit',e=>{e.preventDefault();submitAuth(e.currentTarget,'/auth/local-login')});
$('#authRetry').addEventListener('click',()=>initializeAuth());
$('#downloadCredentials').addEventListener('click',()=>{
  if(!credentialPending)return;
  download('defense-guard-manager-credentials.txt',`Defense Guard SOC Manager credentials\nUsername: ${credentialPending.username}\nPassword: ${credentialPending.password}\n\nStore this plaintext file in an approved password vault and securely delete other copies.\n`,'text/plain;charset=utf-8');
  credentialPending=null;$('#downloadCredentials').disabled=true;$('#downloadCredentials').textContent='Credentials downloaded';
});
$('#continueAfterCredentials').addEventListener('click',()=>{credentialPending=null;initializeAuth()});
$('#logoutButton').addEventListener('click',async()=>{
  try{const result=await requestJSON('/auth/logout',{method:'POST'});auth={csrf:null,user:null,required:false,loginMode:'none'};if(result.logout_url)location.assign(result.logout_url);else location.reload()}
  catch(e){toast(`Sign out failed: ${e.message}`)}
});
function makeLiveData(health,kpis,analytics,alerts,rules,cases,accounts,windowSeconds){
  const layers=health.layers||{},breakdown=analytics.severity_breakdown||{},verdicts=analytics.verdict_breakdown||[];
  const threatCount=verdicts.filter(x=>String(x.verdict).toUpperCase()!=='BENIGN').reduce((n,x)=>n+(Number(x.count)||0),0);
  const cutoff=Date.now()-windowSeconds*1000;
  const records=(Array.isArray(alerts.items)?alerts.items:[]).filter(d=>{
    const time=stamp(d.timestamp)||Number(d.created_at)*1000;
    return time>=cutoff;
  });
  const origins=new Map((analytics.threat_origins||[]).filter(x=>!x.is_private&&Number.isFinite(+x.lat)&&Number.isFinite(+x.lon)).map(x=>[String(x.src_ip),{lat:+x.lat,lon:+x.lon,country:String(x.region||'Unknown')}]));
  const decisions=records.map(d=>{
    const verdict=String(d.final_verdict||'').toLowerCase(),severity=String(d.severity||'').toLowerCase();
    const time=stamp(d.timestamp)||Number(d.created_at)*1000;
    return{id:d.decision_id,time,severity:SEV[severity]?severity:undefined,
      verdict,detection:d.canonical_attack_class||'Unclassified',src:d.src_ip,dst:d.dst_ip,proto:d.proto,
      action:d.recommended_action,riskScore:d.risk_score!=null&&Number.isFinite(+d.risk_score)?+d.risk_score:undefined,
      occurrenceCount:Number(d.occurrence_count)||1,geo:origins.get(String(d.src_ip))};
  });
  const layer=(key,name,statusOverride,metrics={})=>{
    const info=layers[key]||{},status=statusOverride||(info.enabled===false?'paused':(Number(info.errors)||0)>0?'degraded':'ready');
    return{
      key,name,status,enabled:info.enabled!==false,
      latencyMs:metrics.latencyMs,
      latencyBasis:metrics.latencyBasis,
      rateCounter:metrics.rateCounter,
      rateUnit:metrics.rateUnit,
      rateBasis:metrics.rateBasis,
      errors:Number(info.errors)||0,details:info
    };
  };
  const l1=layers.layer1_suricata||{},l2=layers.layer2_ingestion||{};
  const l3=layers.layer3_ml_inference||{},l4=layers.layer4_decision_fusion||{};
  const l5=layers.layer5_async_xai||{},l6=layers.layer6_siem_dashboard||{};
  const kpi=kpis||l6.kpis||{};
  const average=(value,count)=>value!=null&&Number(count)>0&&Number.isFinite(Number(value))?Number(value):undefined;
  const counter=value=>value!=null&&Number.isFinite(Number(value))&&Number(value)>=0?Number(value):undefined;
  const services=[
    layer('layer1_suricata','Suricata sensor',l1.running_live?'capturing':'down',{
      rateCounter:counter(l2.lines_read),rateUnit:'EVE records/s',
      rateBasis:'EVE records read by the ingestion worker'
    }),
    layer('layer2_ingestion','Event ingestion',undefined,{
      latencyMs:average(l2.avg_latency_ms,l2.lines_read),
      latencyBasis:'Average EVE-line processing time since startup',
      rateCounter:counter(l2.flows_published),rateUnit:'flows/s',
      rateBasis:'Flows published to the stream'
    }),
    layer('layer3_ml_inference','ML inference',undefined,{
      latencyMs:average(l3.avg_latency_ms,l3.flows_processed),
      latencyBasis:'Average inference time since startup',
      rateCounter:counter(l3.flows_processed),rateUnit:'flows/s',
      rateBasis:'Flows processed by the ML worker'
    }),
    layer('layer4_decision_fusion','Decision fusion',undefined,{
      latencyMs:average(kpi.avg_fusion_ms_last_24h,kpi.decisions_last_24h),
      latencyBasis:'Average persisted fusion time over the last 24 hours',
      rateCounter:counter(l4.decisions_total),rateUnit:'decisions/s',
      rateBasis:'Decisions produced by the fusion worker'
    }),
    layer('layer5_async_xai','Role-aware XAI',undefined,{
      latencyMs:average(l5.avg_xai_ms,l5.explained_total),
      latencyBasis:'Average explanation time since startup',
      rateCounter:counter(l5.explained_total),rateUnit:'explanations/s',
      rateBasis:'Non-benign decisions explained by the XAI worker'
    }),
    layer('layer6_siem_dashboard','SOC dashboard',undefined,{
      latencyMs:average(health.dashboard_api_latency_ms,1),
      latencyBasis:'One browser request plus JSON response parsing for /api/health; not a rolling average or page-render time',
      rateCounter:counter(kpi.total_flows),rateUnit:'records/s',
      rateBasis:'Records persisted in the dashboard database'
    })
  ];
  return{
    generatedAt:Date.now(),user:auth.user||{},health,
    totals:{decisions:Number(kpis.decisions_last_24h)||0,threats:threatCount,
      highCritical:(Number(breakdown.CRITICAL)||0)+(Number(breakdown.HIGH)||0)},
    timeline:(analytics.timeline||[]).map(x=>({t:x.label,benign:Number(x.benign)||0,threat:Number(x.alerts)||0})),
    decisions,services,mitre:analytics.mitre_breakdown||[],origins:analytics.threat_origins||[],
    cases:Array.isArray(cases.items)?cases.items:[],
    analystAccounts:Array.isArray(accounts.items)?accounts.items:[],
    analystAccountsError:accounts.error||null,
    rules:(rules.items||[]).map(r=>({id:r.id,target:r.src_ip,reason:r.rule_text,expiresAt:Number(r.expires_at)*1000,status:r.status,decisionId:r.decision_id})),
    model:{},analytics
  };
}
function sampleThroughput(services,sampledAt){
  for(const service of services){
    if(!Number.isFinite(service.rateCounter)){
      service.rateState='unavailable';
      continue;
    }
    let samples=throughputSamples.get(service.key)||[];
    const last=samples[samples.length-1];
    if(last&&(service.rateCounter<last.value||sampledAt<=last.at))samples=[];
    const newest=samples[samples.length-1];
    if(!newest||sampledAt-newest.at>=1000)samples.push({at:sampledAt,value:service.rateCounter});
    const cutoff=sampledAt-30000;
    while(samples.length>2&&samples[1].at<cutoff)samples.shift();
    while(samples.length>60)samples.shift();
    throughputSamples.set(service.key,samples);
    const first=samples[0],elapsedMs=sampledAt-first.at;
    if(samples.length<2||elapsedMs<1000){
      service.rateState='sampling';
      continue;
    }
    service.perSec=Math.max(0,(service.rateCounter-first.value)/(elapsedMs/1000));
    service.rateState='measured';
  }
}
const rateNumber=value=>Number.isFinite(value)?value.toLocaleString(undefined,{maximumFractionDigits:1}):'—';
async function load(quiet){
  const seq=++loadSeq,win=WINDOWS[$('#window').value]*3600;
  let next,state=['ok','Connected'];
  try{
    const query=`?window=${win}`,junior=auth.user?.role==='tier1';
    const refreshReadiness=!readinessSnapshot||Date.now()-readinessLoadedAt>=60000;
    const loadAccounts=()=>auth.user?.role==='tier3'&&auth.loginMode==='local_manager'
      ?requestJSON('/api/local-users').catch(error=>({items:[],error:error.message}))
      :Promise.resolve({items:[],error:null});
    const healthStarted=performance.now();
    const health=await requestJSON('/api/health?include_kpis=false&include_readiness=false');
    health.dashboard_api_latency_ms=performance.now()-healthStarted;
    const [readiness,kpis,analytics,alerts,rules,cases,accounts]=await Promise.all([
      refreshReadiness?requestJSON('/api/health?include_kpis=false'):Promise.resolve(readinessSnapshot),
      junior?Promise.resolve({}):requestJSON('/api/kpis'+query),
      junior?Promise.resolve({}):requestJSON('/api/analytics'+query),
      requestJSON('/api/alerts?limit=500'),
      junior?Promise.resolve({items:[]}):requestJSON('/api/rules?active_only=true'),
      requestJSON('/api/cases?limit=500'),
      loadAccounts()
    ]);
    if(refreshReadiness){
      readinessSnapshot={production_readiness:readiness.production_readiness,security:readiness.security};
      readinessLoadedAt=Date.now();
    }
    if(readinessSnapshot){
      health.production_readiness=readinessSnapshot.production_readiness;
      health.security={...health.security,...readinessSnapshot.security};
    }
    next=makeLiveData(health,kpis,analytics,alerts,rules,cases,accounts,win);
    if(health.status!=='healthy'||servicesHaveErrors(next.services))state=['warn','Degraded'];
  }catch(e){
    if(e.status===401){await initializeAuth();return}
    next=empty();state=['bad','Disconnected'];next.error=e.message
  }
  if(seq!==loadSeq)return;
  sampleThroughput(next.services,stamp(next.generatedAt)||Date.now());
  data=next;$('main').classList.toggle('quiet',quiet===true);
  $('#connDot').className='dot '+state[0];$('#connText').textContent=state[1];
  $('#updated').textContent=data.error?'—':new Date(stamp(data.generatedAt)||Date.now()).toLocaleTimeString();
  const b=$('#banner');b.hidden=!data.error;
  b.textContent=data.error?`Live API unavailable: ${data.error}. Displayed metrics are unavailable until the service responds.`:'';
  render();
  if($('#v-live').classList.contains('active')&&!paused)loadStream(streamState.offset);
  if($('#v-telemetry').classList.contains('active'))loadTelemetry(logState.offset);
}
function servicesHaveErrors(services){return services.some(s=>s.errors>0||s.status==='down')}

/* ---------- rendering ---------- */
const incidents=()=>{const q=$('#search').value.trim().toLowerCase(),f=$('#sevFilter').value;
  return data.decisions.filter(d=>isThreat(d)&&(!f||d.severity===f)&&(!q||[d.id,d.src,d.dst,d.detection,d.geo?.country].join(' ').toLowerCase().includes(q)))
  .sort((a,b)=>{const k=sort.key,v=x=>k==='severity'?['low','medium','high','critical'].indexOf(x.severity):k==='time'?stamp(x.time):String(x[k]??'');return (v(a)>v(b)?1:v(a)<v(b)?-1:0)*sort.dir})};
function table(cols,rows,emptyText){
  return `<table><thead><tr>${cols.map(c=>`<th>${c[2]?`<button data-sort="${c[2]}">${c[0]}${sort.key===c[2]?(sort.dir>0?' ↑':' ↓'):''}</button>`:c[0]}</th>`).join('')}</tr></thead><tbody>${
  rows.length?rows.map(r=>`<tr ${r.log_id?`data-log-id="${esc(r.log_id)}" tabindex="0"`:r.id&&r.verdict?`data-id="${esc(r.id)}" tabindex="0"`:''}>${cols.map(c=>`<td>${c[1](r)}</td>`).join('')}</tr>`).join(''):`<tr><td class="empty" colspan="${cols.length}">${esc(emptyText)}</td></tr>`}</tbody></table>`}
const COLS=s=>[['Time',d=>clock(d.time),s&&'time'],['Severity',d=>sev(d.severity),s&&'severity'],['Detection',d=>esc(d.detection),s&&'detection'],['Source',d=>esc(d.src),s&&'src'],['Destination',d=>esc(d.dst),s&&'dst'],['Verdict',d=>esc(d.verdict)]];
const spark=(vals,color)=>{if(vals.length<2)return'';const m=Math.max(...vals,1);return `<svg class="spark" viewBox="0 0 110 30" preserveAspectRatio="none" aria-hidden="true"><polyline fill="none" stroke="var(${color})" stroke-width="2" vector-effect="non-scaling-stroke" points="${vals.map((v,i)=>`${i*110/(vals.length-1)},${28-v/m*26}`).join(' ')}"/></svg>`};
const trend=vals=>{if(vals.length<4)return'';const h=Math.floor(vals.length/2),sum=a=>a.reduce((x,y)=>x+y,0),a=sum(vals.slice(0,h)),b=sum(vals.slice(-h));if(!a)return'';const p=Math.round((b-a)/a*100);return `<span class="delta" title="Later half of the window compared with the earlier half">${p>0?'▲':p<0?'▼':'■'} ${Math.abs(p)}%</span>`};
const kpi=(label,val,note,extra='',tone='--line')=>`<div class="card s3 kpi" style="--tone:var(${tone})"><div class="label">${label}</div><div class="val">${val}</div><div class="sub">${note}</div>${extra}</div>`;
function bars(el,entries,color,fmt=num){const m=Math.max(...entries.map(e=>Math.abs(e[1])),1e-9);
  $(el).innerHTML=entries.length?entries.map(([k,v,c])=>`<div class="bar" title="${esc(k)}: ${fmt(v)}"><span>${esc(k)}</span><div><b style="width:${Math.abs(v)/m*100}%;background:var(${c||color||'--benign'})"></b></div><span>${fmt(v)}</span></div>`).join(''):'<p class="empty">No data in this window.</p>'}
const count=(rows,key)=>Object.entries(rows.reduce((a,d)=>(d[key]&&(a[d[key]]=(a[d[key]]||0)+1),a),Object.create(null))).sort((a,b)=>b[1]-a[1]).slice(0,6);
const health=s=>({ready:'ok',capturing:'ok',degraded:'warn',paused:'bad',down:'bad'}[s]||'');

function renderActivityChart(rows){
  const chart=$('#activityChart'),items=Array.isArray(rows)?rows:[];
  const total=items.reduce((sum,row)=>sum+(Number(row.benign)||0)+(Number(row.threat)||0),0);
  const threats=items.reduce((sum,row)=>sum+(Number(row.threat)||0),0);
  $('#activityNote').textContent=total
    ?threats?`${num(total)} decisions shown across the selected window.`:`${num(total)} decisions shown; no threat decisions were recorded in this window.`
    :'No decisions were recorded in the selected time window.';
  if(!total){
    chart.innerHTML='<p class="empty" style="grid-column:1/-1">No decision data to chart.</p>';
    return;
  }
  const max=Math.max(...items.map(row=>(Number(row.benign)||0)+(Number(row.threat)||0)),1);
  chart.innerHTML=items.map(row=>{
    const benign=Number(row.benign)||0,threat=Number(row.threat)||0;
    const benignHeight=benign?Math.max(2,Math.round(174*benign/max)):0;
    const threatHeight=threat?Math.max(2,Math.round(174*threat/max)):0;
    return`<div class="activity-bin" title="${esc(row.t)} · Benign ${num(benign)} · Threat ${num(threat)}"><div class="activity-bars"><i class="activity-bar benign" style="height:${benignHeight}px"></i><i class="activity-bar threat" style="height:${threatHeight}px"></i></div><span class="activity-time">${esc(row.t)}</span></div>`;
  }).join('');
}

function render(){
  document.body.classList.toggle('still',!cfg.motion);
  const T=data.totals||{},all=data.decisions.filter(isThreat),tl=data.timeline;
  $('#hello').textContent='Good day'+(data.user?.name?', '+data.user.name:'');
  $('#kpis').innerHTML=kpi('Decisions in window',num(T.decisions)+trend(tl.map(x=>x.benign+x.threat)),'Stored pipeline decisions',spark(tl.map(x=>x.benign+x.threat),'--accent'),'--accent')
   +kpi('Threats in window',num(T.threats)+trend(tl.map(x=>x.threat)),'Non-benign decisions',spark(tl.map(x=>x.threat),'--critical'),'--critical')
   +kpi('High / critical',num(T.highCritical),'Needs analyst attention','','--high')
   +kpi('Active IPS rules',data.error?'—':num(data.rules.length),'Time-limited enforced rules','','--good');
  $('#navCount').textContent=T.highCritical||'';
  $('#health').innerHTML=data.services.length?data.services.map(s=>`<div class="row"><span><i class="dot ${health(s.status)}"></i>${esc(s.name)}</span><span class="sub">${esc(s.status).toUpperCase()}</span></div>`).join(''):'<p class="empty">No service data.</p>';
  $('#priority').innerHTML=table(COLS(false),[...all].sort((a,b)=>stamp(b.time)-stamp(a.time)).slice(0,6),'No incident decisions recorded.');
  const found=incidents(),PER=15,pages=Math.max(Math.ceil(found.length/PER),1);page=Math.min(page,pages-1);
  $('#incidents').innerHTML=table(COLS(true),found.slice(page*PER,(page+1)*PER),'No incidents match.');
  $('#pager').innerHTML=`<span>${found.length?page*PER+1:0}–${Math.min((page+1)*PER,found.length)} of ${num(found.length)}</span><span><button class="ctl" data-page="-1" ${page?'':'disabled'}>Previous</button> Page ${page+1} of ${pages} <button class="ctl" data-page="1" ${page<pages-1?'':'disabled'}>Next</button></span>`;
  $('#activityTable').innerHTML=table([['Period end',r=>clock(r.t)],['Benign',r=>num(r.benign)],['Threat',r=>num(r.threat)]],tl,'No data.');
  renderActivityChart(data.timeline);
  const bySev=all.length?Object.keys(SEV).map(k=>[SEV[k][0]+' '+k,all.filter(d=>d.severity===k).length,SEV[k][1]]):[];
  bars('#bySev',bySev);bars('#ovSev',bySev);bars('#ovSrc',count(all,'src'),'--critical');bars('#ovDet',count(all,'detection'));
  bars('#byProto',count(data.decisions,'proto'));bars('#bySrc',count(all,'src'),'--critical');bars('#byDet',count(all,'detection'));
  $('#services').innerHTML=table([
    ['Service',s=>esc(s.name)],
    ['Status',s=>`<span class="sev"><i class="dot ${health(s.status)}"></i>${esc(s.status)}</span>`],
    ['Errors',s=>num(s.errors)],
    ['Latency measurement',s=>Number.isFinite(s.latencyMs)
      ?`<span title="${esc(s.latencyBasis)}">${num(s.latencyMs)} ms${s.key==='layer6_siem_dashboard'?' RTT':' avg'}</span>`
      :'Not measured'],
    ['Throughput',s=>Number.isFinite(s.perSec)
      ?`<span title="${esc(s.rateBasis)}">${rateNumber(s.perSec)} ${esc(s.rateUnit)}</span>`
      :s.rateState==='sampling'?'Sampling…':'Not measured'],
    ['Layer control',s=>{
      if(auth.user?.role!=='tier3'||!/^layer[2-5]_/.test(s.key))return'—';
      const action=s.enabled?'stop':'start',label=s.enabled?'Pause':'Start';
      return`<button class="ctl" type="button" data-layer-control="${esc(s.key)}" data-action="${action}">${label}</button>`;
    }]
  ],data.services,'No service data.');
  $('#rules').innerHTML=table([['Target',r=>esc(r.target)],['Reason',r=>esc(r.reason)],['Expires',r=>esc(when(r.expiresAt))],['',r=>canRevoke()?`<button class="ctl" data-remove="${esc(r.id)}">Revoke</button>`:'Manager access required']],data.rules,data.error?'Rules unavailable.':'No active rules.');
  const validation=(data.health?.production_readiness?.checks||[]).find(x=>/model validation and calibration/i.test(x.name||''));
  $('#modelKpis').innerHTML=kpi('Model release evidence',esc(data.error?'UNAVAILABLE':validation?.status||'NOT REPORTED'),esc(validation?.evidence||'Live API does not expose model evaluation metrics.'));
  const f={};all.forEach(d=>d.features?.forEach(x=>{(f[x.name]??=[]).push(Math.abs(x.value))}));
  bars('#features',Object.entries(f).map(([k,v])=>[k,v.reduce((a,b)=>a+b,0)/v.length]).sort((a,b)=>b[1]-a[1]),'--low',v=>v.toFixed(2));
  $('#matrix').innerHTML='<p class="empty">No independent evaluation-set confusion matrix is exposed by the live API.</p>';
  $('#summary').textContent=data.error?'Live API unavailable.':`${$('#window').selectedOptions[0].text}: ${num(T.decisions)} stored decisions, ${num(T.threats)} non-benign decisions, ${num(T.highCritical)} high or critical, ${data.rules.length} active IPS rules.`;
  renderExtra(all);
  renderRoleDashboard(all);
  scenes.forEach(s=>s.dirty=true);drawVisible();
}

/* ---------- per-tab summaries and charts ---------- */
const RANK={low:1,medium:2,high:3,critical:4}, sevColor=s=>Object.hasOwn(SEV,s??'')?SEV[s][1]:'--muted';
const strip=(id,items)=>$('#st-'+id).innerHTML=items.map(([l,v,n,t])=>`<div class="card kpi" style="--tone:var(${t||'--accent'})"><div class="label">${l}</div><div class="val">${data.error?'—':v}</div><div class="sub">${n}</div></div>`).join('');
function columns(el,entries){const m=Math.max(...entries.map(e=>e[1]),1);
  $(el).innerHTML=entries.length?`<div class="cols">${entries.map(([l,v,c])=>`<div class="col" title="${esc(l)}: ${num(v)}"><b>${num(v)}</b><i style="height:${v/m*75}%;background:var(${c||'--benign'})"></i><span>${esc(l)}</span></div>`).join('')}</div>`:'<p class="empty">No data in this window.</p>'}
function donut(el,entries){const total=entries.reduce((a,e)=>a+e[1],0);if(!total){$(el).innerHTML='<p class="empty">No data in this window.</p>';return}
  let at=0;const C=2*Math.PI*50;
  $(el).innerHTML=`<div class="donut"><svg viewBox="0 0 130 130" role="img" aria-label="Donut chart, total ${total}">${entries.filter(e=>e[1]).map(([l,v,c])=>{const len=v/total*C,o=`<circle cx="65" cy="65" r="50" fill="none" stroke="var(${c})" stroke-width="18" stroke-dasharray="${Math.max(len-2,1)} ${C}" stroke-dashoffset="${-at}" transform="rotate(-90 65 65)"><title>${esc(l)}: ${v}</title></circle>`;at+=len;return o}).join('')}<text x="65" y="72" text-anchor="middle" fill="var(--text)" font-size="22" font-weight="700">${num(total)}</text></svg><ul>${entries.map(([l,v,c])=>`<li><span><i style="background:var(${c})"></i>${esc(l)}</span><b>${num(v)}</b></li>`).join('')}</ul></div>`}
const sevSplit=rows=>Object.keys(SEV).map(k=>[k,rows.filter(d=>d.severity===k).length,SEV[k][1]]);
const uniq=a=>new Set(a.filter(Boolean)).size;
const isPrivate=ip=>/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:)/i.test(ip);
function assetRows(){const m=new Map(),get=ip=>m.get(ip)||m.set(ip,{ip,events:0,threats:0,score:0,worst:null}).get(ip);
  data.decisions.forEach(d=>{[d.src,d.dst].forEach(ip=>{if(ip&&isPrivate(String(ip)))get(String(ip)).events++});
    if(isThreat(d)&&d.dst&&isPrivate(String(d.dst))){const a=get(String(d.dst));a.threats++;a.score=Math.min(a.score+({critical:10,high:6,medium:3,low:1}[d.severity]||0),100);if((RANK[d.severity]||0)>(RANK[a.worst]||0))a.worst=d.severity}});
  return[...m.values()].sort((a,b)=>b.score-a.score||b.threats-a.threats)}
const TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact'];
function sankey(all){
  const cols=['src','detection','dst'].map(k=>count(all,k).slice(0,5).map(e=>e[0]));
  if(!cols[0].length){$('#sankey').innerHTML='<p class="empty">No incidents in this window.</p>';return}
  const W=900,H=260,x=[130,450,770],y=(c,v)=>(cols[c].indexOf(v)+.5)*H/cols[c].length,links={};
  all.forEach(d=>[[0,'src','detection'],[1,'detection','dst']].forEach(([c,a,b])=>{if(!cols[c].includes(String(d[a]))||!cols[c+1].includes(String(d[b])))return;const k=JSON.stringify([c,String(d[a]),String(d[b])]);const l=links[k]||(links[k]={n:0,w:'low'});l.n++;if((RANK[d.severity]||0)>RANK[l.w])l.w=d.severity}));
  const max=Math.max(...Object.values(links).map(l=>l.n),1);
  $('#sankey').innerHTML=`<svg class="sankey" viewBox="0 0 ${W} ${H}">${Object.entries(links).map(([k,l])=>{const[c,a,b]=JSON.parse(k),x1=x[c]+(c?90:0),x2=x[c+1]-(c?0:90),y1=y(c,a),y2=y(c+1,b),mid=(x1+x2)/2;return`<path d="M${x1} ${y1}C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}" stroke="var(${sevColor(l.w)})" stroke-width="${1.5+l.n/max*9}"><title>${esc(a)} to ${esc(b)}: ${l.n}</title></path>`}).join('')}${cols.map((list,c)=>list.map(v=>`<text x="${c===0?x[0]-6:c===2?x[2]+6:x[1]}" y="${y(c,v)+4}" text-anchor="${['end','middle','start'][c]}">${esc(v.length>28?v.slice(0,27)+'…':v)}</text>`).join('')).join('')}</svg>`}

function renderExtra(all){
  const tl=data.timeline,sv=data.services,by=s=>all.filter(d=>d.severity===s).length;
  /* incidents */
  strip('incidents',[['Open incidents',num(all.length),'In loaded decisions','--critical'],['Critical',num(by('critical')),'Act first','--critical'],['High',num(by('high')),'Act today','--high'],['Unique sources',num(uniq(all.map(d=>d.src))),'Distinct attacker addresses']]);
  donut('#incDonut',all.length?sevSplit(all):[]);columns('#incTime',tl.map(x=>[clock(x.t),x.threat,'--critical']));
  /* map */
  const located=all.filter(d=>d.geo),countries=located.map(d=>({c:d.geo.country||'Unknown'})),top=count(countries,'c');
  strip('map',[['Region estimates',num(located.length),'Top source-IP aggregates only','--critical'],['Regions',num(uniq(countries.map(x=>x.c))),'Registry macro-regions, not countries'],['Top region',esc(top[0]?.[0]),top[0]?top[0][1]+' incidents':'No data','--high'],['Not plotted',num(all.length-located.length),'Private, unknown, or outside top source list','--medium']]);
  bars('#byCountry',top,'--critical');
  $('#feed').innerHTML=[...all].sort((a,b)=>stamp(b.time)-stamp(a.time)).slice(0,5).map(d=>`<div class="row"><span><i class="dot" style="background:var(${sevColor(d.severity)})"></i>${esc(d.detection)}</span><span class="sub">${esc(d.geo?.country??d.src)} · ${clock(d.time)}</span></div>`).join('')||'<p class="empty">No attacks in this window.</p>';
  /* analytics, network */
  sankey(all);
  const dec=data.decisions;
  strip('network',[['Hosts seen',num(uniq(dec.flatMap(d=>[d.src,d.dst]))),'In loaded decisions'],['Threat sources',num(uniq(all.map(d=>d.src))),'Sent malicious traffic','--critical'],['Connections',num(uniq(dec.map(d=>d.src&&d.dst&&d.src+'>'+d.dst))),'Unique source to destination pairs'],['Most targeted',esc(count(all,'dst')[0]?.[0]),'Host with most incidents','--high']]);
  /* assets */
  const A=assetRows();
  strip('assets',[['Internal assets',num(A.length),'Private-range hosts seen'],['With incidents',num(A.filter(a=>a.threats).length),'Received at least one threat','--high'],['High exposure',num(A.filter(a=>a.score>=50).length),'Local heuristic score 50+','--critical'],['No threats seen',num(A.filter(a=>!a.threats).length),'In this loaded window','--good']]);
  $('#assets').innerHTML=table([['Host',a=>esc(a.ip)],['Heuristic exposure',a=>`<div class="bar" style="grid-template-columns:110px 30px;margin:0"><div><b style="width:${a.score}%;background:var(${a.score>=50?'--critical':a.score>=20?'--high':'--benign'})"></b></div><span>${a.score}</span></div>`],['Worst',a=>sev(a.worst)],['Incidents',a=>num(a.threats)],['Events',a=>num(a.events)]],A.slice(0,20),'No internal hosts in this window.');
  bars('#targets',count(all,'dst'),'--high');
  /* mitre */
  const mapped=data.mitre.filter(x=>x&&TACTICS.includes(x.tactic)),per=t=>mapped.filter(d=>d.tactic===t).reduce((n,d)=>n+(Number(d.count)||0),0),mx=Math.max(...TACTICS.map(per),1),topT=Object.entries(mapped.reduce((m,d)=>(m[d.tactic]=(m[d.tactic]||0)+(Number(d.count)||0),m),{})).sort((a,b)=>b[1]-a[1]);
  const mappedCount=mapped.reduce((n,d)=>n+(Number(d.count)||0),0);
  strip('mitre',[['Mapped incidents',num(mappedCount),'Have an ATT&CK tactic'],['Tactics observed',`${uniq(mapped.map(d=>d.tactic))} / ${TACTICS.length}`,'Stages of the attack chain','--high'],['Techniques',num(mapped.length),'Distinct methods'],['Top tactic',esc(topT[0]?.[0]),topT[0]?topT[0][1]+' incidents':'No data','--critical']]);
  $('#matrix2').innerHTML=TACTICS.map(t=>{const n=per(t),tech=mapped.filter(d=>d.tactic===t).sort((a,b)=>(Number(b.count)||0)-(Number(a.count)||0))[0];return`<div class="tac" style="background:rgba(229,72,77,${n?.12+n/mx*.45:0})"><strong>${t}</strong><b>${num(n)}</b><small>${esc(tech?.technique_id||'No activity')} ${esc(tech?.technique_name||'')}</small></div>`}).join('');
  $('#techniques').innerHTML=table([['Technique ID',r=>esc(r.technique_id)],['Technique',r=>esc(r.technique_name)],['Tactic',r=>esc(r.tactic)],['Incidents',r=>num(Number(r.count)||0)]],mapped,'No mapped techniques reported by the live API.');
  /* pipeline */
  const healthy=sv.filter(x=>health(x.status)==='ok').length;
  const workerStages=sv.filter(x=>x.key==='layer2_ingestion'||x.key==='layer3_ml_inference'||x.key==='layer4_decision_fusion'||x.key==='layer5_async_xai');
  const workerLatencies=workerStages.filter(x=>Number.isFinite(x.latencyMs));
  const slow=[...workerLatencies].sort((a,b)=>b.latencyMs-a.latencyMs)[0];
  const dashboardRtt=sv.find(x=>x.key==='layer6_siem_dashboard')?.latencyMs;
  const sensorRate=Number.isFinite(sv[0]?.perSec)
    ?`${rateNumber(sv[0].perSec)} ${esc(sv[0].rateUnit)}`
    :sv[0]?.rateState==='sampling'?'Sampling…':'Not measured';
  strip('pipeline',[
    ['Healthy services',sv.length?`${healthy} / ${sv.length}`:'—','Ready or capturing',healthy===sv.length?'--good':'--critical'],
    ['Worker stages measured',`${workerLatencies.length} / ${workerStages.length}`,'Per-stage averages; not end-to-end latency'],
    ['Slowest worker stage',slow?esc(slow.name):'Not measured',slow?`${num(slow.latencyMs)} ms average`:'No stage timing available','--medium'],
    ['Health API response',Number.isFinite(dashboardRtt)?`${num(dashboardRtt)} ms`:'Not measured','One browser-to-/api/health round trip']
  ]);
  bars('#latency',workerLatencies.map(x=>[x.name,x.latencyMs]),'--low',v=>num(v)+' ms');
  /* rules */
  const blocked=new Set(data.rules.map(x=>String(x.target))),open=count(all.filter(d=>!blocked.has(String(d.src))),'src'),soon=data.rules.filter(x=>stamp(x.expiresAt)&&stamp(x.expiresAt)-Date.now()<36e5).length;
  strip('rules',[['Active rules',num(data.rules.length),'Currently blocking','--good'],['Expiring soon',num(soon),'Within one hour','--medium'],['Unblocked sources',num(uniq(all.filter(d=>!blocked.has(String(d.src))).map(d=>d.src))),'Have incidents, no rule','--high'],['Block suggested',num(all.filter(d=>/block/i.test(d.action??'')&&!blocked.has(String(d.src))).length),'Incidents awaiting action','--critical']]);
  $('#unblocked').innerHTML=table([['Source',r=>esc(r[0])],['Incidents',r=>num(r[1])],['',r=>`<button class="ctl" data-search="${esc(r[0])}">Review incidents</button>`]],open,'Nothing waiting.');
  /* models */
  donut('#verdicts',dec.length?[['benign',dec.filter(d=>!isThreat(d)).length,'--benign'],['threat',dec.filter(isThreat).length,'--critical']]:[]);
  columns('#confidence',[]);
  renderStream();
}

const CASE_STATUS={new:'New',escalated:'Escalated to expert',closed:'False-positive review',resolved:'Resolved'};
const caseOf=d=>(data.cases||[]).find(c=>String(c.decision_id)===String(d.id))||{status:'new',note:''};
const caseStatus=d=>{
  const c=caseOf(d);
  return c.status==='closed'&&c.updated_role!=='tier1'?'Closed (false-positive review)':CASE_STATUS[c.status]||CASE_STATUS.new;
};
const caseUpdatedAt=c=>{const value=Number(c.updated_at);return value?value*1000:stamp(c.updated_at)};
const caseCols=actions=>[
  ['Severity',d=>sev(d.severity)],['Detection',d=>esc(d.detection)],
  ['Source',d=>esc(d.src)],['Destination',d=>esc(d.dst)],
  ['Status',d=>esc(caseStatus(d))],
  ['Analyst note',d=>`<span style="white-space:normal;display:inline-block;min-width:160px">${esc(caseOf(d).note||'—')}</span>`],
  ['',actions]
];
const rolePlaybook=d=>{
  const detection=String(d.detection||'').toLowerCase();
  if(/recon|scan|probe/.test(detection))return['This activity may be checking which services are reachable.',['Check whether the source is an approved scanner.','Review connection volume and any later successful sessions.'],'unexpected access follows the scan'];
  if(/brute|credential|ssh/.test(detection))return['Repeated authentication-like traffic can indicate password guessing.',['Check authentication logs for successful logins.','Review attempted account names and source reputation.','Confirm whether the source is approved automation.'],'any login succeeded or the source is not recognized'];
  if(/web|injection|sql/.test(detection))return['The model found traffic patterns associated with a web attack.',['Review the web server logs and response codes.','Check whether the application owner recognizes this activity.','Do not treat this model result alone as proof of exploitation.'],'the request reached a sensitive service or impact is unclear'];
  if(/lateral|smb|rpc/.test(detection))return['The traffic may indicate movement between internal systems.',['Check endpoint and authentication logs on both hosts.','Confirm whether the connection is expected administration.','Escalate quickly if the destination is sensitive.'],'the connection is unexpected or privileged access may be involved'];
  if(/behavior|anomal/.test(detection))return['The flow looks unusual compared with the model baseline; unusual does not always mean malicious.',['Compare with this host’s normal traffic.','Check endpoint and service-owner context.','Ask an Expert to review if the cause is unclear.'],'you cannot explain the unusual behavior'];
  return['The detection system marked this flow for review.',['Read the stored ML and Suricata evidence.','Check related network or endpoint logs.','Confirm whether this traffic is expected.'],'evidence is incomplete or the activity is unexpected'];
};
async function updateCase(id,status){
  const prompts={
    escalated:'Why are you sending this case to an Expert?',
    closed:'Why do you think this may be a false positive? An Expert can review it.',
    resolved:'What evidence supports resolving this case?',
    new:'Why are you reopening this case?'
  };
  const note=prompt(prompts[status]||'Add a short case note:');
  if(note===null)return;
  if(!note.trim())return toast('A short analyst note is required.');
  try{
    await requestJSON(`/api/alerts/${encodeURIComponent(id)}/case`,{
      method:'POST',body:JSON.stringify({status,note:note.trim().slice(0,500)})
    });
    toast(`Case updated: ${CASE_STATUS[status]}.`);
    await load(true);
  }catch(error){toast(`Case update failed: ${error.message}`)}
}
function renderRoleDashboard(all){
  const role=auth.user?.role;
  if(role==='tier1'){
    const queue=all.filter(d=>caseOf(d).status==='new')
      .sort((a,b)=>(RANK[b.severity]||0)-(RANK[a.severity]||0)||stamp(a.time)-stamp(b.time));
    const handled=all.filter(d=>caseOf(d).status!=='new')
      .sort((a,b)=>caseUpdatedAt(caseOf(b))-caseUpdatedAt(caseOf(a)));
    strip('desk',[
      ['Waiting for me',num(queue.length),'New non-benign decisions','--high'],
      ['Critical waiting',num(queue.filter(d=>d.severity==='critical').length),'Review these first','--critical'],
      ['Escalated',num(all.filter(d=>caseOf(d).status==='escalated').length),'With the Expert','--medium'],
      ['Flagged for review',num(all.filter(d=>caseOf(d).status==='closed'&&caseOf(d).updated_role==='tier1').length),'Possible false positives','--good']
    ]);
    $('#navCount').textContent=queue.length||'';
    const next=queue[0];
    if(next){
      const[summary,checks,escalateWhen]=rolePlaybook(next);
      $('#next').innerHTML=`<div class="head"><div><div class="sub">NEXT CASE · ${esc(next.id)}</div><h2 style="font-size:20px">${esc(next.detection)}</h2></div>${sev(next.severity)}</div><p>${esc(summary)}</p><p class="sub" style="margin:6px 0 12px">Risk score ${num(next.riskScore)}/100 · ${clock(next.time)}</p>${checks.map(x=>`<p style="padding:3px 0">• ${esc(x)}</p>`).join('')}<p style="margin:10px 0"><b>Send to Expert if</b> ${esc(escalateWhen)}.</p><button class="ctl primary" data-case="escalated" data-inc="${esc(next.id)}">Escalate to Expert</button> <button class="ctl" data-case="closed" data-inc="${esc(next.id)}">Suggest false positive</button> <button class="ctl" data-id="${esc(next.id)}">Review evidence</button>`;
    }else $('#next').innerHTML='<p class="empty">No new threat decisions are waiting in the selected time range.</p>';
    donut('#deskDonut',queue.length?sevSplit(queue):[]);
    $('#queue').innerHTML=table(COLS(false),queue,'Nothing waiting in this time range.');
    $('#handled').innerHTML=table(caseCols(d=>`<button class="ctl" data-id="${esc(d.id)}">Review</button>`),handled,'No cases handled yet.');
    const guides=[
      ['Port scan','Check for approved scanning, connection volume, and later successful sessions. Escalate if a sensitive service was reached.'],
      ['Credential attempts','Check authentication logs for successful logins and confirm whether the source is approved automation.'],
      ['Web attack pattern','Review web-server records and response codes. A model alert alone does not prove exploitation.'],
      ['Lateral movement','Compare endpoint and authentication logs on both hosts; escalate unexpected privileged connections.'],
      ['Behavioral anomaly','Compare with normal host behavior. An anomaly is unusual, not proof of an attack.'],
      ['Unclassified','Review stored ML and Suricata evidence, then ask the service owner whether the flow is expected.']
    ];
    $('#playbooks').innerHTML=guides.map(([title,text])=>`<div class="card s6"><h2>${esc(title)}</h2><p style="margin-top:8px">${esc(text)}</p></div>`).join('');
  }else if(role==='tier2'){
    const escalated=all.filter(d=>caseOf(d).status==='escalated')
      .sort((a,b)=>(RANK[b.severity]||0)-(RANK[a.severity]||0)||stamp(a.time)-stamp(b.time));
    const suggestions=all.filter(d=>caseOf(d).status==='closed'&&caseOf(d).updated_role==='tier1');
    const waiting=all.filter(d=>caseOf(d).status==='new');
    const blocked=new Set(data.rules.map(rule=>String(rule.target)));
    strip('command',[
      ['Escalations waiting',num(escalated.length),'Junior analyst requests','--critical'],
      ['False-positive suggestions',num(suggestions.length),'Review before confirming','--high'],
      ['Critical sources unblocked',num(uniq(all.filter(d=>d.severity==='critical'&&!blocked.has(String(d.src))).map(d=>d.src))),'Needs evidence-led review','--medium'],
      ['New cases',num(waiting.length),'Awaiting first triage','--low']
    ]);
    $('#navCount').textContent=escalated.length||'';
    $('#escalations').innerHTML=table(caseCols(d=>`<button class="ctl" data-id="${esc(d.id)}">Review</button> <button class="ctl primary" data-case="resolved" data-inc="${esc(d.id)}">Resolve</button>`),escalated,'No escalations waiting.');
    donut('#triage',all.length?[
      ['new',waiting.length,'--medium'],['escalated',escalated.length,'--critical'],
      ['false-positive review',suggestions.length,'--low'],
      ['resolved',all.filter(d=>caseOf(d).status==='resolved').length,'--good']
    ]:[]);
    $('#qa').innerHTML=table(caseCols(d=>`<button class="ctl" data-id="${esc(d.id)}">Review</button> <button class="ctl primary" data-case="closed" data-inc="${esc(d.id)}">Confirm false positive</button> <button class="ctl" data-case="new" data-inc="${esc(d.id)}">Reopen</button>`),suggestions,'No false-positive suggestions waiting.');
  }else if(role==='tier3'){
    renderManagerTeamActivity();
  }
}
function renderManagerTeamActivity(){
  $('#managerTeamPanel').hidden=false;
  const cases=data.cases||[];
  const activityFor=name=>cases.filter(c=>String(c.updated_by||'').toLowerCase()===String(name).toLowerCase());
  let analysts=data.analystAccounts.map(user=>({name:user.username,role:user.role}));
  if(!analysts.length){
    const observed=new Map();
    cases.forEach(c=>{
      if(!c.updated_by)return;
      const key=String(c.updated_by).toLowerCase();
      if(!observed.has(key))observed.set(key,{name:c.updated_by,role:c.updated_role});
    });
    analysts=[...observed.values()];
  }
  const rows=analysts.map(analyst=>{
    const items=activityFor(analyst.name);
    const latest=[...items].sort((a,b)=>caseUpdatedAt(b)-caseUpdatedAt(a))[0];
    return{
      name:analyst.name,role:analyst.role,updates:items.length,
      escalated:items.filter(c=>c.status==='escalated').length,
      resolved:items.filter(c=>c.status==='resolved').length,
      latest:latest?when(caseUpdatedAt(latest)):'No case changes yet'
    };
  });
  $('#managerTeamNote').textContent=auth.loginMode==='local_manager'
    ?data.analystAccountsError
      ?`Could not load local accounts (${data.analystAccountsError}); saved case updates are still shown.`
      :'Saved case activity by local analyst account; this does not represent live login presence.'
    :'Entra account roster is not available here; showing analysts with saved case updates only.';
  $('#teamActivity').innerHTML=table([
    ['Analyst',r=>esc(r.name)],['Role',r=>esc(roleLabel(r.role))],
    ['Cases last updated',r=>num(r.updates)],['Escalated now',r=>num(r.escalated)],
    ['Resolved now',r=>num(r.resolved)],['Latest update',r=>esc(r.latest)]
  ],rows,data.analystAccountsError?`Account roster unavailable: ${data.analystAccountsError}`:'No analyst accounts or case updates are available.');
}

/* ---------- live stream ---------- */
let stream=[],seen=new Set(),freshStreamIds=new Set(),streamInitialized=false,paused=false,streamRequestSeq=0;
const streamState={items:[],total:0,limit:50,offset:0,error:null};
function renderStream(){
  if(paused)return;
  drawStream();
}
function drawStream(){
  stream=streamState.items;
  const fresh=freshStreamIds;freshStreamIds=new Set();
  const t=stream.filter(isThreat).length;
  const streamStatus=paused?'Paused':data.error?'Unavailable':pushConnected?'Live push':'Polling fallback';
  const refreshNote=pushConnected?`Decision push active; fallback every ${cfg.every||'off'}s`:cfg.every?`Fallback refresh every ${cfg.every}s`:'Auto refresh is off';
  const firstItem=streamState.total?streamState.offset+1:0,lastItem=Math.min(streamState.offset+stream.length,streamState.total);
  const pages=Math.max(Math.ceil(streamState.total/streamState.limit),1),currentPage=stream.length?Math.floor(streamState.offset/streamState.limit)+1:0;
  strip('live',[
    ['Events on page',num(stream.length),`${num(firstItem)}–${num(lastItem)} of ${num(streamState.total)} in selected time range`],
    ['Threats on page',num(t),'Non-benign decisions','--critical'],
    ['Benign decisions',num(stream.length-t),'From this page','--good'],
    ['Stream',streamStatus,refreshNote,'--medium']
  ]);
  $('#liveNote').textContent=pushConnected
    ?'New fused decisions update over the authenticated live connection; periodic refresh remains a fallback.'
    :'Waiting for the authenticated live connection; periodic refresh is the fallback.';
  const emptyText=streamState.error?`Events unavailable: ${streamState.error}`:'No events recorded.';
  $('#stream').innerHTML=table([['Time',d=>stamp(d.time)?new Date(d.time).toLocaleTimeString():'—'],['Severity',d=>sev(d.severity)],['Detection',d=>esc(d.detection)],['Source',d=>esc(d.src)],['Destination',d=>esc(d.dst)],['Protocol',d=>esc(d.proto)],['Action',d=>esc(d.action)]],stream,emptyText).replace(/<tr ([^>]*?)data-id="([^"]*)"/g,(m,a,id)=>[...fresh].some(f=>esc(f)===id)?`<tr class="new" data-id="${id}"`:m);
  $('#streamPager').innerHTML=`<span>${firstItem}–${lastItem} of ${num(streamState.total)} events in selected time range</span><span><button class="ctl" data-stream-page="-1" ${streamState.offset?'':'disabled'}>Previous</button> Page ${currentPage||1} of ${pages} <button class="ctl" data-stream-page="1" ${lastItem<streamState.total?'':'disabled'}>Next</button></span>`;
}
async function loadStream(offset=streamState.offset){
  const seq=++streamRequestSeq;
  streamState.offset=Math.max(0,offset);
  streamState.error=null;
  const params=new URLSearchParams({
    limit:String(streamState.limit),
    offset:String(streamState.offset),
    since_seconds:String(WINDOWS[$('#window').value]*3600)
  });
  try{
    const result=await requestJSON('/api/alerts?'+params.toString());
    if(seq!==streamRequestSeq)return;
    streamState.items=(Array.isArray(result.items)?result.items:[]).map(d=>({
      id:d.decision_id,time:d.timestamp,severity:SEV[String(d.severity||'').toLowerCase()]?String(d.severity).toLowerCase():undefined,
      verdict:String(d.final_verdict||'').toLowerCase(),detection:d.canonical_attack_class||'Unclassified',
      src:d.src_ip,dst:d.dst_ip,proto:d.proto,action:d.recommended_action,
      riskScore:d.risk_score!=null&&Number.isFinite(+d.risk_score)?+d.risk_score:undefined,
      occurrenceCount:Number(d.occurrence_count)||1
    }));
    if(streamState.offset===0){
      freshStreamIds=new Set(streamInitialized?streamState.items.filter(d=>!seen.has(d.id)).map(d=>d.id):[]);
      streamInitialized=true;
    }else freshStreamIds=new Set();
    streamState.items.forEach(d=>seen.add(d.id));
    if(seen.size>2000)seen=new Set([...seen].slice(-1000));
    streamState.total=Number(result.total)||0;
    streamState.offset=Number(result.offset)||0;
  }catch(error){
    if(error.status===401){await initializeAuth();return}
    streamState.items=[];streamState.total=0;streamState.error=error.message;
  }
  if(!paused)drawStream();
}
function connectPush(){
  if(pushSocket&&(pushSocket.readyState===WebSocket.CONNECTING||pushSocket.readyState===WebSocket.OPEN))return;
  const scheme=location.protocol==='https:'?'wss:':'ws:';
  const socket=new WebSocket(`${scheme}//${location.host}/ws/alerts`);
  pushSocket=socket;
  socket.onopen=()=>{pushConnected=true;pushRetryMs=1000;renderStream()};
  socket.onmessage=event=>{
    let message;
    try{message=JSON.parse(event.data)}catch(error){console.error('Invalid live-update message:',error);return}
    if(message.event==='connected'){pushConnected=true;renderStream()}
    if(message.event==='batch_processed'&&Number(message.data?.decisions_count)>0){
      clearTimeout(pushRefreshTimer);
      pushRefreshTimer=setTimeout(()=>{if(!document.hidden)load(true)},75);
    }
  };
  socket.onclose=()=>{
    if(pushSocket===socket)pushSocket=null;
    pushConnected=false;renderStream();
    clearTimeout(pushRetryTimer);
    const delay=pushRetryMs;pushRetryMs=Math.min(pushRetryMs*2,30000);
    pushRetryTimer=setTimeout(connectPush,delay);
  };
  socket.onerror=()=>socket.close();
}
$('#pause').onclick=e=>{paused=!paused;e.target.textContent=paused?'Resume':'Pause';if(paused)drawStream();else loadStream(streamState.offset)};

/* ---------- navigation ---------- */
const ICON={map:'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',live:'M3 12h4l3-8 4 16 3-8h4',telemetry:'M4 4h16v16H4zM8 8h8M8 12h8M8 16h5',assets:'M4 4h16v12H4zM8 20h8M12 16v4',mitre:'M3 4h5v6H3zM10 4h5v16h-5zM17 4h4v11h-4z',overview:'M3 3h8v8H3zM13 3h8v5h-8zM13 10h8v11h-8zM3 13h8v8H3z',incidents:'M12 3l10 18H2zM12 10v5M12 18v.01',analytics:'M4 20V10M10 20V4M16 20v-7M22 20H2',network:'M12 3v6M5 21v-6h14v6M12 9v6',pipeline:'M3 12h18M7 8v8M17 8v8',rules:'M6 11h12v10H6zM8 11V7a4 4 0 018 0v4',models:'M12 3l9 5v8l-9 5-9-5V8zM3 8l9 5 9-5M12 13v8',reports:'M6 3h9l4 4v14H6zM9 12h7M9 16h7',settings:'M4 6h16M4 12h16M4 18h16M9 4v4M15 10v4M8 16v4'};
const MANAGER_PAGES=[['Operations',[['overview','Overview'],['live','Live events'],['incidents','Incidents'],['pipeline','Pipeline'],['telemetry','Telemetry']]],['Investigate',[['analytics','Analytics'],['network','Network map'],['mitre','MITRE ATT&CK']]],['Management',[['users','Analyst access'],['rules','IPS rules'],['reports','Reports'],['settings','Display settings']]]];
const JUNIOR_PAGES=[['Triage',[['desk','My queue'],['guide','Playbooks'],['incidents','Incident evidence'],['live','Live events']]]];
const EXPERT_PAGES=[['Review',[['command','Command centre'],['incidents','Incident evidence'],['live','Live events'],['analytics','Analytics']]],['Operations',[['pipeline','Pipeline'],['rules','IPS rules'],['telemetry','Telemetry'],['reports','Reports']]]];
let activePages=[];
function renderNavigation(){
  const role=auth.user?.role;
  const pages=role==='tier1'?JUNIOR_PAGES:role==='tier2'?EXPERT_PAGES:MANAGER_PAGES;
  const canAdminUsers=role==='tier3'&&auth.loginMode==='local_manager';
  const visiblePages=canAdminUsers?pages:pages.map(([group,links])=>[group,links.filter(([id])=>id!=='users')]);
  activePages=visiblePages.flatMap(([group,links])=>links.map(([id])=>id));
  const badgePage=role==='tier1'?'desk':role==='tier2'?'command':'incidents';
  $('#managerCaptureControls').hidden=role!=='tier3';
  $('#nav').innerHTML=visiblePages.map(([group,links])=>`<h4>${group}</h4>`+links.map(([id,name])=>`<button data-go="${id}" title="${name}"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="${ICON[id]||'M4 12h16'}"/></svg><span>${name}</span>${id===badgePage?'<b class="badge" id="navCount"></b>':''}</button>`).join('')).join('');
}
function defaultPage(){
  return auth.user?.role==='tier1'?'desk':auth.user?.role==='tier2'?'command':'overview';
}
function go(id){if(!$('#v-'+id)||!activePages.includes(id))id=defaultPage();
  $$('.view').forEach(v=>v.classList.toggle('active',v.id==='v-'+id));
  $$('nav button').forEach(b=>b.dataset.go===id?b.setAttribute('aria-current','page'):b.removeAttribute('aria-current'));
  $('#app').classList.remove('menu');$('#drawer').classList.remove('open');
  $('#title').textContent=$(`nav button[data-go=${id}] span`)?.textContent||'SOC dashboard';$('#app').classList.remove('menu');
  if(location.hash!=='#'+id)history.replaceState(null,'','#'+id);scrollTo(0,0);drawVisible();
  if(id==='telemetry')loadTelemetry(0);
  if(id==='live'){streamState.offset=0;if(!paused)loadStream(0)}
  if(id==='pipeline'&&auth.user?.role==='tier3')loadCaptureInterfaces();
  if(id==='users')loadLocalUsers()}

async function loadLocalUsers(){
  const target=$('#localUsers');
  if(!target)return;
  target.innerHTML='<p class="empty">Loading analyst accounts…</p>';
  try{
    const result=await requestJSON('/api/local-users');
    const users=Array.isArray(result.items)?result.items:[];
    target.innerHTML=table([
      ['Username',user=>esc(user.username)],
      ['Role',user=>esc(roleLabel(user.role))],
      ['Created',user=>esc(when(Number(user.created_at)*1000))]
    ],users,'No analyst accounts created yet.');
  }catch(error){target.innerHTML=`<p class="auth-error" role="alert">Could not load analyst accounts: ${esc(error.message)}</p>`}
}
$('#refreshUsers').onclick=loadLocalUsers;
$('#userCreateForm').onsubmit=async event=>{
  event.preventDefault();
  const form=event.currentTarget,errorNode=$('#userCreateError');
  errorNode.hidden=true;
  const values=Object.fromEntries(new FormData(form).entries());
  if(values.password!==values.password_confirmation){
    errorNode.textContent='The passwords do not match.';errorNode.hidden=false;return;
  }
  try{
    const result=await requestJSON('/api/local-users',{method:'POST',body:JSON.stringify(values)});
    form.reset();toast(`Created ${roleLabel(result.user.role)} account: ${result.user.username}.`);
    await loadLocalUsers();
  }catch(error){errorNode.textContent=error.message;errorNode.hidden=false}
};
async function loadCaptureInterfaces(){
  const select=$('#captureInterface'),message=$('#captureMessage');
  if(auth.user?.role!=='tier3')return;
  message.textContent='Loading active network interfaces…';
  try{
    const result=await requestJSON('/api/suricata/interfaces');
    const selected=select.value||'auto';
    select.innerHTML='<option value="auto">Auto-detect interface</option>'+
      (Array.isArray(result.items)?result.items:[]).map(item=>
        `<option value="${esc(item.name)}">${esc(item.name)}${item.ipv4?` · ${esc(item.ipv4)}`:''}</option>`
      ).join('');
    if([...select.options].some(option=>option.value===selected))select.value=selected;
    message.textContent=result.items?.length
      ?`${result.items.length} active interface(s) found. Choose one or keep auto-detect.`
      :'No active interfaces were reported; auto-detect may still work.';
  }catch(error){message.textContent=`Could not load interfaces: ${error.message}`}
}
$('#refreshInterfaces').onclick=loadCaptureInterfaces;
$('#startCapture').onclick=async()=>{
  if(auth.user?.role!=='tier3')return toast('Manager access is required.');
  const iface=$('#captureInterface').value;
  if(!confirm(`Start live Suricata capture on "${iface}"? This starts real packet monitoring on the selected interface.`))return;
  $('#startCapture').disabled=true;$('#captureMessage').textContent='Starting live capture…';
  try{
    const result=await requestJSON('/api/suricata/start',{method:'POST',body:JSON.stringify({interface:iface})});
    $('#captureMessage').textContent=result.message||'Live capture started.';
    toast('Suricata capture started.');await load();
  }catch(error){$('#captureMessage').textContent=`Could not start capture: ${error.message}`}
  finally{$('#startCapture').disabled=false}
};
$('#stopCapture').onclick=async()=>{
  if(auth.user?.role!=='tier3')return toast('Manager access is required.');
  if(!confirm('Stop live Suricata capture? This will stop new sensor events reaching the pipeline.'))return;
  $('#stopCapture').disabled=true;$('#captureMessage').textContent='Stopping live capture…';
  try{
    const result=await requestJSON('/api/suricata/stop',{method:'POST'});
    $('#captureMessage').textContent=result.message||'Live capture stopped.';
    toast('Suricata capture stopped.');await load();
  }catch(error){$('#captureMessage').textContent=`Could not stop capture: ${error.message}`}
  finally{$('#stopCapture').disabled=false}
};
$('#services').onclick=async event=>{
  const button=event.target.closest('[data-layer-control]');
  if(!button)return;
  if(auth.user?.role!=='tier3')return toast('Manager access is required.');
  const layerId=button.dataset.layerControl,action=button.dataset.action;
  const layerName=button.closest('tr')?.cells[0]?.textContent||layerId;
  const interfaceName=$('#captureInterface').value||'auto';
  const message=action==='stop'
    ?`Pause only ${layerName}? All other layers will keep running. Events may wait at this stage until it is resumed.`
    :`Start only ${layerName}? All other layers will keep their current state.`;
  if(!confirm(message))return;
  button.disabled=true;
  try{
    const path=`/api/pipeline/layers/${encodeURIComponent(layerId)}/${action}`;
    const result=await requestJSON(path,{
      method:'POST',
      ...(action==='start'?{body:JSON.stringify({interface:interfaceName})}:{})
    });
    toast(result.message||`${layerName} ${action==='start'?'started':'paused'}.`);
    await load();
  }catch(error){
    toast(`Could not ${action} ${layerName}: ${error.message}`);
    await load();
  }finally{button.disabled=false}
};

/* ---------- stored telemetry ---------- */
function renderTelemetry(){
  const rows=logState.items.map(item=>({...item,time:Number(item.created_at)*1000}));
  strip('telemetry',[
    ['Records',logError?'Unavailable':num(logState.total),'Matching current filters'],
    ['Page size',num(logState.items.length),'Stored records returned'],
    ['Retention',logState.retentionDays==null?'Not reported':`${num(logState.retentionDays)} days`,'Configured server retention'],
    ['Status',logError?'Unavailable':'Connected',logError||'Authenticated logs API','--good']
  ]);
  $('#logRetention').textContent=logState.retentionDays==null?'':`Retention: ${logState.retentionDays} days`;
  $('#telemetryTable').innerHTML=logError
    ?`<p class="empty">Telemetry unavailable: ${esc(logError)}</p>`
    :table([
      ['Time',r=>esc(when(r.time))],['Category',r=>esc(r.category)],['Level',r=>esc(r.level)],
      ['Source',r=>esc(r.source)],['Event',r=>esc(r.event_type)],['Flow ID',r=>esc(r.flow_id)],
      ['Message',r=>esc(r.message)]
    ],rows,'No telemetry records match these filters.');
  const first=logState.total?logState.offset+1:0,last=Math.min(logState.offset+logState.items.length,logState.total);
  $('#logPager').innerHTML=`<span>${first}–${last} of ${num(logState.total)}</span><span><button class="ctl" data-log-page="-1" ${logState.offset?'':'disabled'}>Previous</button> Page ${logState.items.length?Math.floor(logState.offset/logState.limit)+1:0} <button class="ctl" data-log-page="1" ${last<logState.total?'':'disabled'}>Next</button></span>`;
}
async function loadTelemetry(offset=0){
  logState.offset=Math.max(0,offset);logError=null;
  const params=new URLSearchParams({limit:String(logState.limit),offset:String(logState.offset)});
  for(const [key,value] of [['category',$('#logCategory').value],['level',$('#logLevel').value],['search',$('#logSearch').value.trim()]])
    if(value)params.set(key,value);
  try{
    const result=await requestJSON('/api/logs?'+params.toString());
    logState={...logState,items:Array.isArray(result.items)?result.items:[],total:Number(result.total)||0,
      offset:Number(result.offset)||0,limit:Number(result.limit)||logState.limit,retentionDays:result.retention_days};
  }catch(e){
    if(e.status===401){await initializeAuth();return}
    logError=e.message;logState.items=[];logState.total=0;
  }
  renderTelemetry();
}
async function openLogDetail(logId){
  const el=$('#drawer');el.classList.add('open');el.innerHTML='<p class="empty">Loading telemetry details…</p>';
  try{
    const item=await requestJSON('/api/logs/detail?log_id='+encodeURIComponent(logId));
    const fields=[['Category',item.category],['Level',item.level],['Source',item.source],['Event',item.event_type],['Time',when(Number(item.created_at)*1000)],['Flow ID',item.flow_id],['Message',item.message]];
    const details=JSON.stringify(item.details??{},null,2);
    el.innerHTML=`<div class="head"><div><h2>Telemetry record</h2><div class="sub">${esc(item.log_id)}</div></div><button class="ctl" data-close aria-label="Close">✕</button></div>${fields.map(([k,v])=>`<div class="row"><span class="sub">${k}</span><span>${esc(v)}</span></div>`).join('')}<h2 style="margin:14px 0 8px">Event details</h2><pre style="white-space:pre-wrap;overflow-wrap:anywhere;color:var(--muted);font-family:inherit;font-size:12px;line-height:1.6">${esc(details)}</pre>`;
  }catch(e){el.innerHTML=`<div class="head"><h2>Telemetry record</h2><button class="ctl" data-close aria-label="Close">✕</button></div><p class="auth-error" role="alert">Could not load telemetry details: ${esc(e.message)}</p>`}
}
$('#logApply').onclick=()=>loadTelemetry(0);
$('#logSearch').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();loadTelemetry(0)}};

/* ---------- incident drawer ---------- */
let toastT;function toast(m){const t=$('#toast');t.textContent=m;t.style.display='block';clearTimeout(toastT);toastT=setTimeout(()=>t.style.display='none',3500)}
function canManage(){return ['tier2','tier3'].includes(auth.user?.role)||data.health?.security?.local_mutations_enabled===true}
function canRevoke(){return auth.user?.role==='tier3'||data.health?.security?.local_mutations_enabled===true}
function roleEvidenceHtml(view,role,decision){
  if(!view||typeof view!=='object')return'<p class="empty">No stored role-aware XAI evidence is available for this decision.</p>';
  const evidence=decision?.evidence&&typeof decision.evidence==='object'?decision.evidence:{};
  const ml=evidence.ml&&typeof evidence.ml==='object'?evidence.ml:{};
  const suricata=evidence.suricata&&typeof evidence.suricata==='object'?evidence.suricata:{};
  const drivers=role==='tier1'?view.top_3_shap_drivers:view.top_10_feature_attributions;
  const driverRows=Array.isArray(drivers)?drivers.map(item=>{
    if(!item||typeof item!=='object')return'';
    const label=item.category||item.description||'Feature';
    const impact=item.shap_impact??item.class_shap??item.binary_shap;
    const explanation=item.plain_english||item.description||'';
    return`<div class="row"><span>${esc(label)}</span><span>${esc(explanation)}${impact==null?'':` · SHAP ${esc(impact)}`}</span></div>`;
  }).join(''):'';
  const triage=Array.isArray(view.triage_summary)?view.triage_summary:[];
  const mitre=view.mitre_attack;
  const mitreText=mitre&&typeof mitre==='object'
    ?[mitre.technique_id,mitre.technique,mitre.tactic,mitre.severity].filter(Boolean).join(' · ')
    :'Not mapped';
  const mlText=[
    ml.predicted_class&&`Predicted class: ${ml.predicted_class}`,
    ml.verdict&&`ML verdict: ${ml.verdict}`,
    ml.classification_source&&`Source: ${ml.classification_source}`,
    ml.attack_probability!=null&&Number.isFinite(Number(ml.attack_probability))&&`Attack probability: ${(Number(ml.attack_probability)*100).toFixed(1)}%`,
    ml.anomaly_score!=null&&Number.isFinite(Number(ml.anomaly_score))&&`Anomaly score: ${Number(ml.anomaly_score).toFixed(3)}`
  ].filter(Boolean).join(' · ')||'No detailed ML evidence was stored.';
  const suricataText=[
    suricata.signature&&`Signature: ${suricata.signature}`,
    suricata.sid&&`SID ${suricata.sid}`,
    suricata.action&&`Action: ${suricata.action}`
  ].filter(Boolean).join(' · ')||view.suricata_summary||'No matching Suricata evidence was stored.';
  const cards=[
    ['Combined system verdict',`${decision?.final_verdict||view.final_verdict||view.verdict||'Not reported'} · ${decision?.severity||view.severity||'severity not reported'} · risk ${decision?.risk_score??view.risk_score??'not reported'}/100`],
    ['ML evidence',mlText],
    ['Suricata evidence',suricataText],
    ['MITRE ATT&CK',mitreText],
    ['Decision reason',view.decision_reason||view.conflict_note||'No additional decision reason was stored.'],
    ['Counterfactual insight',view.counterfactual_insight||'Not available for this decision.'],
    ['Governance note',role==='tier3'?view.governance_note:'']
  ].filter(([,text])=>text);
  return`${cards.map(([title,text])=>`<div class="row"><span class="sub">${esc(title)}</span><span>${esc(text)}</span></div>`).join('')}${driverRows?`<h3 style="margin:14px 0 6px">Feature influence (TreeSHAP)</h3>${driverRows}`:'<p class="sub" style="margin-top:12px">No feature-level TreeSHAP drivers were stored for this role.</p>'}${triage.length?`<h3 style="margin:14px 0 6px">Triage checks</h3>${triage.map(check=>`<p style="padding:3px 0">• ${esc(typeof check==='string'?check:JSON.stringify(check))}</p>`).join('')}`:''}<p class="sub" style="margin-top:12px">TreeSHAP shows which recorded features influenced this model output. It does not prove malicious intent or confirm an attack.</p>`;
}
async function requestPlainEnglish(id,button){
  const output=$('#plainEnglish');button.disabled=true;button.textContent='Explaining…';
  output.innerHTML='<p class="sub">Requesting a short advisory explanation of the stored XAI evidence…</p>';
  try{
    const result=await requestJSON(`/api/alerts/${encodeURIComponent(id)}/plain-english`,{method:'POST'});
    output.innerHTML=`<div class="row"><span class="sub">AI explanation · ${esc(roleLabel(result.role))}</span><span>${esc(result.model)}</span></div><p style="white-space:pre-wrap;margin:10px 0">${esc(result.explanation)}</p><p class="sub">${esc(result.privacy)} This text is advisory; the stored ML/Suricata verdict remains authoritative.</p>`;
  }catch(error){output.innerHTML=`<p class="auth-error" role="alert">AI explanation unavailable: ${esc(error.message)}</p>`}
  finally{button.disabled=false;button.textContent='Explain XAI in simple English'}
}
async function openDrawer(id,who='analyst'){
  const item=data.decisions.find(x=>String(x.id)===String(id))||stream.find(x=>String(x.id)===String(id));
  if(!item)return;
  const el=$('#drawer'),role=auth.user?.role||'tier1';
  el.classList.add('open');el.innerHTML='<p class="empty">Loading decision details…</p>';
  try{
    const detail=await requestJSON(`/api/alerts/${encodeURIComponent(id)}?role=${role}`);
    const d=detail.decision||{},view=detail.role_view;
    const fields=[
      ['Severity',sev(item.severity)],['Verdict',esc(item.verdict)],['Time',esc(when(item.time))],
      ['Source',esc(d.src_ip||item.src)],['Destination',esc(d.dst_ip||item.dst)],
      ['Protocol',esc(d.proto||item.proto)],['Ports',esc(`${d.src_port??'—'} → ${d.dst_port??'—'}`)],
      ['Risk score',d.risk_score!=null&&Number.isFinite(+d.risk_score)?num(+d.risk_score):'Not reported'],
      ['Action',esc(d.recommended_action||item.action)]
    ];
    const currentCase=caseOf(item),caseActions=[];
    if(role==='tier1'&&currentCase.status==='new')caseActions.push(['escalated','Escalate to Expert'],['closed','Suggest false positive']);
    if(role==='tier2'){
      if(currentCase.status==='escalated'||(currentCase.status==='closed'&&currentCase.updated_role==='tier1'))caseActions.push(['closed','Confirm false positive']);
      if(currentCase.status!=='resolved')caseActions.push(['resolved','Resolve case']);
      if(currentCase.status==='closed'||currentCase.status==='resolved')caseActions.push(['new','Reopen case']);
    }
    if(role==='tier3')caseActions.push(...[['escalated','Escalate'],['closed','Mark false-positive review'],['resolved','Resolve'],['new','Reopen']]);
    const casePanel=`<h3 style="margin:16px 0 8px">Case status · ${esc(caseStatus(item))}</h3>${currentCase.note?`<p class="sub" style="margin-bottom:8px">Latest note: ${esc(currentCase.note)}</p>`:''}${caseActions.map(([status,label])=>`<button class="ctl ${status==='resolved'?'primary':''}" data-case="${status}" data-inc="${esc(id)}">${label}</button> `).join('')}`;
    const explainButton=detail.xai_available&&view?`<button class="ctl primary" id="explainXai" data-explain="${esc(id)}">Explain XAI in simple English</button><div id="plainEnglish" style="margin-top:10px"></div>`:'<p class="sub" style="margin-top:12px">AI explanation unavailable because there is no stored XAI result for this decision.</p>';
    const approve=canManage()&&isThreat(item)?`<div class="row"><label class="sub" for="approveDuration">Temporary block duration</label><select class="ctl" id="approveDuration"><option value="15">15 minutes</option><option value="60" selected>1 hour</option><option value="1440">24 hours</option></select></div><p style="margin-top:14px"><button class="ctl primary" data-approve="${esc(id)}">Approve and enforce</button></p>`:'';
    el.innerHTML=`<div class="head"><div><h2>${esc(item.detection)}</h2><div class="sub">${esc(id)} · ${esc(roleLabel(role))}</div></div><button class="ctl" data-close aria-label="Close">✕</button></div>${fields.map(([k,v])=>`<div class="row"><span class="sub">${k}</span><span>${v}</span></div>`).join('')}${casePanel}<h2 style="margin:18px 0 8px">Role-aware evidence</h2>${roleEvidenceHtml(view,role,d)}<div style="margin-top:14px">${explainButton}</div>${approve}`;
    $('#explainXai')?.addEventListener('click',event=>requestPlainEnglish(id,event.currentTarget));
  }catch(e){el.innerHTML=`<div class="head"><h2>Decision details</h2><button class="ctl" data-close aria-label="Close">✕</button></div><p class="auth-error" role="alert">Could not load decision details: ${esc(e.message)}</p>`}
}

/* ---------- actions ---------- */
function download(name,text,type){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}
function exportCsv(){const k=['id','time','severity','verdict','detection','src','dst','proto','riskScore','action','occurrenceCount'];
  const cell=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'};
  download('defense-guard-incidents.csv',[k.join(','),...incidents().map(d=>k.map(x=>cell(x==='time'?(stamp(d.time)?new Date(d.time).toISOString():''):d[x])).join(','))].join('\n'),'text/csv')}
async function approveDecision(id){
  const item=data.decisions.find(x=>String(x.id)===String(id)),ttl=Number($('#approveDuration')?.value)||60;
  if(!item||!confirm(`Approve a ${ttl}-minute IPS block for ${item.src} based on ${item.detection}?`))return;
  try{
    await requestJSON(`/api/alerts/${encodeURIComponent(id)}/approve`,{method:'POST',body:JSON.stringify({role:auth.user?.role||'tier2',ttl_minutes:ttl})});
    toast('IPS rule approved and enforced.');$('#drawer').classList.remove('open');await load();
  }catch(e){toast(`Approval failed: ${e.message}`)}
}
document.addEventListener('click',async e=>{const t=e.target.closest('button,tr[data-id],tr[data-log-id]');if(!t)return;
  if(t.dataset.go)go(t.dataset.go);
  else if(t.dataset.streamPage)loadStream(streamState.offset+Number(t.dataset.streamPage)*streamState.limit);
  else if(t.dataset.logPage)loadTelemetry(logState.offset+Number(t.dataset.logPage)*logState.limit);
  else if(t.dataset.page){page+=+t.dataset.page;render()}
  else if(t.dataset.sort){page=0;sort={key:t.dataset.sort,dir:sort.key===t.dataset.sort?-sort.dir:-1};render()}
  else if(t.dataset.logId)openLogDetail(t.dataset.logId);
  else if(t.dataset.id)openDrawer(t.dataset.id);
  else if(t.dataset.case)updateCase(t.dataset.inc,t.dataset.case);
  else if(t.dataset.who)openDrawer(t.dataset.for,t.dataset.who);
  else if(t.hasAttribute('data-close'))$('#drawer').classList.remove('open');
  else if(t.dataset.search){$('#search').value=t.dataset.search;page=0;go('incidents');render()}
  else if(t.dataset.approve)approveDecision(t.dataset.approve);
  else if(t.dataset.remove){
    if(!canRevoke()){toast('Manager authorization is required to revoke IPS rules.');return}
    const id=t.dataset.remove;if(!confirm('Revoke this active IPS rule?'))return;
    try{await requestJSON(`/api/rules/${encodeURIComponent(id)}/revoke`,{method:'POST'});toast('IPS rule revoked.');await load()}
    catch(x){toast(`Revoke failed: ${x.message}`)}
  }});
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('#drawer').classList.remove('open');if(e.key==='Enter'&&e.target.dataset?.id)openDrawer(e.target.dataset.id)});
$('#scrim').onclick=()=>$('#app').classList.remove('menu');
$('#menu').onclick=()=>$('#app').classList.toggle(innerWidth<=760?'menu':'collapsed');
$('#search').oninput=()=>{page=0;if($('#search').value)go('incidents');render()};
$('#sevFilter').onchange=()=>{page=0;render()};$('#window').onchange=()=>{page=0;streamState.offset=0;load()};$('#refresh').onclick=()=>load();
$('#csv').onclick=$('#csv2').onclick=exportCsv;
$('#json').onclick=()=>{
  const snapshot={
    source:'authenticated-live-api',generatedAt:data.generatedAt,totals:data.totals,
    timeline:data.timeline,decisions:data.decisions,
    services:data.services.map(({name,status,errors,latencyMs,perSec})=>({name,status,errors,latencyMs,perSec})),
    rules:data.rules,mitre:data.mitre,origins:data.origins
  };
  download('defense-guard-snapshot.json',JSON.stringify(snapshot,null,2),'application/json')
};
$('#printReport').onclick=()=>window.print();
$('#tableToggle').onclick=e=>{const t=$('#activityTable'),g=$('#activityChart');t.hidden=!t.hidden;g.hidden=!t.hidden;e.target.textContent=t.hidden?'Table view':'Chart view'};
const sf=$('#settings');sf.every.value=cfg.every;sf.motion.checked=cfg.motion;
let timer;const schedule=()=>{clearInterval(timer);if(+cfg.every)timer=setInterval(()=>{if(!document.hidden)load(true)},cfg.every*1000)};
sf.onsubmit=e=>{e.preventDefault();Object.assign(cfg,{every:+sf.every.value,motion:sf.motion.checked});store.set(cfg);schedule();load();toast('Display preferences saved.')};
addEventListener('hashchange',()=>go(location.hash.slice(1)));

/* ---------- Three.js ---------- */
const scenes=[];
function drawVisible(){scenes.forEach(s=>{if(s.host.offsetParent){s.resize();if(s.dirty){s.dirty=false;s.rebuild()}s.paint()}})}
function makeScene(id,pos,look,build){
  const host=$('#gl-'+id);
  let renderer;try{renderer=new THREE.WebGLRenderer({antialias:true,alpha:true})}catch{host.innerHTML='<p class="empty">3D is unavailable in this browser (WebGL is off). Tables and bars still work.</p>';return}
  renderer.setPixelRatio(Math.min(devicePixelRatio,2));host.appendChild(renderer.domElement);
  const layer=document.createElement('div');host.appendChild(layer);
  const scene=new THREE.Scene(),camera=new THREE.PerspectiveCamera(38,2,.1,200),group=new THREE.Group();
  scene.add(group,new THREE.HemisphereLight(0xffffff,0x1b2a40,2.200));
  const sun=new THREE.DirectionalLight(0xffffff,1.200);sun.position.set(4,9,7);scene.add(sun);
  const target=new THREE.Vector3(...look);camera.position.set(...pos);camera.lookAt(target);
  const baseOffset=camera.position.clone().sub(target),baseDistance=baseOffset.length();
  let distance=baseDistance,theta=Math.atan2(baseOffset.x,baseOffset.z),phi=Math.acos(baseOffset.y/baseDistance);
  const updateCamera=()=>{camera.position.set(
    target.x+distance*Math.sin(phi)*Math.sin(theta),
    target.y+distance*Math.cos(phi),
    target.z+distance*Math.sin(phi)*Math.cos(theta)
  );camera.lookAt(target)};
  let w=0,h=0,labels=[],pick=[],tick=[];
  const api={host,dirty:true,group,
    label(text,x,y,z,cls=''){const el=document.createElement('div');el.className='lbl '+cls;el.textContent=text;layer.appendChild(el);labels.push([el,new THREE.Vector3(x,y,z)])},
    add(mesh,info,onClick){group.add(mesh);if(info){mesh.userData={info,onClick};pick.push(mesh)}return mesh},
    animate(fn){tick.push(fn)},
    resize(){const W=host.clientWidth,H=host.clientHeight;if(!W||(W===w&&H===h))return;w=W;h=H;renderer.setSize(W,H);camera.aspect=W/H;camera.updateProjectionMatrix();
      distance=baseDistance*Math.max(1,1.900/camera.aspect);updateCamera()},
    rebuild(){group.traverse(o=>{o.geometry?.dispose();o.material?.dispose()});group.clear();layer.innerHTML='';labels=[];pick=[];tick=[];build(api)},
    paint(){renderer.render(scene,camera);for(const[el,v]of labels){const p=v.clone().project(camera);el.style.left=(p.x+1)/2*w+'px';el.style.top=(1-p.y)/2*h+'px';el.style.display=p.z<1?'':'none'}},
    frame(t){if(cfg.motion)tick.forEach(f=>f(t));api.paint()}};
  const ray=new THREE.Raycaster(),m=new THREE.Vector2();let down;
  const hit=e=>{const r=renderer.domElement.getBoundingClientRect();m.set((e.clientX-r.left)/r.width*2-1,-(e.clientY-r.top)/r.height*2+1);ray.setFromCamera(m,camera);return ray.intersectObjects(pick)[0]?.object};
  renderer.domElement.onpointermove=e=>{
    if(down){theta-= (e.clientX-down.lastX)*.006;phi=Math.max(.12,Math.min(Math.PI*.49,phi+(e.clientY-down.lastY)*.005));down.lastX=e.clientX;down.lastY=e.clientY;updateCamera();return}
    const o=hit(e),tip=$('#tip');if(!o){tip.style.display='none';return}tip.textContent=o.userData.info;tip.style.display='block';tip.style.left=Math.min(e.clientX+12,innerWidth-190)+'px';tip.style.top=e.clientY+12+'px'};
  renderer.domElement.onpointerleave=()=>$('#tip').style.display='none';
  renderer.domElement.onpointerdown=e=>{down={startX:e.clientX,startY:e.clientY,lastX:e.clientX,lastY:e.clientY};renderer.domElement.setPointerCapture(e.pointerId)};
  renderer.domElement.onpointerup=e=>{if(down&&Math.hypot(e.clientX-down.startX,e.clientY-down.startY)<5)hit(e)?.userData.onClick?.();down=null};
  renderer.domElement.onwheel=e=>{if(id!=='network'&&id!=='map')return;e.preventDefault();distance=Math.max(baseDistance*.55,Math.min(baseDistance*2.5,distance+e.deltaY*.01));updateCamera()};
  new ResizeObserver(()=>{if(host.offsetParent){api.resize();api.paint()}}).observe(host);
  scenes.push(api);
}
const mat=(c,o={})=>new THREE.MeshStandardMaterial({color:css(c),roughness:.55,metalness:.1,...o});
const box=(w,h,d,c,x,z)=>{const m=new THREE.Mesh(new THREE.BoxGeometry(w,h,d),mat(c));m.position.set(x,h/2,z);return m};
const line=(a,b,color,opacity=1)=>new THREE.Line(new THREE.BufferGeometry().setFromPoints([a,b]),new THREE.LineBasicMaterial({color,transparent:true,opacity}));
const floor=s=>{const g=new THREE.GridHelper(s,s,0x2a3d58,0x1a2940);g.position.y=-.01;return g};

function buildSkyline(S){
  S.group.add(floor(24));const grid={};data.decisions.filter(isThreat).forEach(d=>{if(!Object.hasOwn(SEV,d.severity??'')||!stamp(d.time))return;const k=d.severity+new Date(stamp(d.time)).getHours();grid[k]=(grid[k]||0)+1});
  const max=Math.max(...Object.values(grid),1);
  Object.keys(SEV).forEach((s,r)=>{const z=-4.200+r*2.800;S.label(s,-10.700,.1,z);
    for(let h=0;h<24;h++){const v=grid[s+h];if(v)S.add(box(.5,v/max*3.500,.8,SEV[s][1],-9.200+h*.8,z),`${String(h).padStart(2,'0')}:00 · ${s}\n${v} incident(s)`)}});
  for(let h=0;h<24;h+=3)S.label(String(h).padStart(2,'0')+':00',-9.200+h*.8,0,5.800);
}
function buildNetwork(S){
  const hosts=new Map(),links=new Map();
  data.decisions.forEach(d=>{if(!d.src||!d.dst)return;d={...d,src:String(d.src),dst:String(d.dst)};const t=isThreat(d);
    [d.src,d.dst].forEach(ip=>{const h=hosts.get(ip)||{n:0,bad:0};h.n++;if(t&&ip===d.src)h.bad++;hosts.set(ip,h)});
    const k=d.src+'>'+d.dst;links.set(k,links.get(k)||t)});
  const top=[...hosts].sort((a,b)=>b[1].bad-a[1].bad||b[1].n-a[1].n).slice(0,24),at={};
  S.group.add(floor(18));
  if(!top.length){S.label('No hosts in this window',0,.5,0);return}
  top.forEach(([ip,h],i)=>{const a=i/top.length*Math.PI*2,R=h.bad?6.500:4,p=new THREE.Vector3(Math.cos(a)*R,h.bad?1.200+(i%3)*.5:.8+(i%2)*.4,Math.sin(a)*R);at[ip]=p;
    const node=new THREE.Mesh(h.bad?new THREE.OctahedronGeometry(.45):new THREE.SphereGeometry(.34,20,14),mat(h.bad?'--critical':'--benign'));node.position.copy(p);
    S.add(node,`${ip}\n${h.n} decisions, ${h.bad} threats as source\nClick to view incidents`,()=>{$('#search').value=ip;go('incidents');render()});
    S.label(ip,p.x,p.y+.65,p.z,'node')});
  let n=0;links.forEach((bad,k)=>{const[s,d]=k.split('>');if(!bad||!at[s]||!at[d])return;
    const curve=new THREE.QuadraticBezierCurve3(at[s],at[s].clone().add(at[d]).multiplyScalar(.5).setY(3.500),at[d]);
    S.group.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(30)),new THREE.LineBasicMaterial({color:css('--critical'),transparent:true,opacity:.55})));
    const off=n++*.137,dot=new THREE.Mesh(new THREE.SphereGeometry(.09,8,6),mat('--high'));dot.position.copy(curve.getPoint((.4+off)%1));S.group.add(dot);
    S.animate(t=>dot.position.copy(curve.getPoint((t/3000+off)%1)))});
}
function buildPipeline(S){
  const sv=data.services,n=sv.length;S.group.add(floor(20));if(!n){S.label('No service data',0,1.500,0);return}
  const step=Math.min(3.200,16/Math.max(n-1,1)),x=i=>(i-(n-1)/2)*step;
  sv.forEach((s,i)=>{const c={ok:'--good',warn:'--medium',bad:'--critical','':'--line'}[health(s.status)],y=1.300;
    const b=box(1.400,1.400,1.400,c,x(i),0);b.position.y=y;S.add(b,`${s.name}\n${s.status} · ${s.errors} reported errors`);
    S.label(s.name,x(i),i%2?3.100:-.4,i%2?0:1,'node');S.label(String(s.status).toUpperCase(),x(i),i%2?2.500:.1,1);
    if(i<n-1){S.group.add(line(new THREE.Vector3(x(i)+.7,y,0),new THREE.Vector3(x(i+1)-.7,y,0),0x3a5173));
      if(s.status!=='down'&&sv[i+1].status!=='down')for(let k=0;k<3;k++){const d=new THREE.Mesh(new THREE.SphereGeometry(.1,8,6),mat('--accent'));const from=x(i)+.7,len=step-1.400;d.position.set(from+len*(k+.5)/3,y,0);S.group.add(d);S.animate(t=>d.position.x=from+len*((t/1400+k/3)%1))}}});
}

/* World land mask, 2 degree grid (Natural Earth via world-atlas), run-length encoded in base 36. */
const LAND='19.d 1o.3 1s.d 26.1,16.4 1b.8 1k.p 2q.6 3s.4,y.1 13.1 15.1 1b.4 1h.r 2p.2 2t.1,t.1 w.2 z.2 13.2 17.2 1o.k 3c.3 3t.1 3v.8 4f.2,s.4 17.1 1q.i 39.2 3p.c,r.3 v.7 14.2 19.8 1q.g 38.2 3g.2 3j.3 3n.n 4g.5,9.a o.1 q.1 v.9 16.2 1b.3 1f.5 1r.g 2s.5 3g.2 3j.17 4v.1,1.2p 32.2 35.2,0.1 5.2j 2z.3,a.z 1b.1 1d.1 1i.3 1s.6 27.3 2n.5 2t.7 31.1y,7.10 1f.3 1t.4 2l.6 2t.1y 4s.6,8.8 j.o 1f.4 1l.1 2l.6 2t.1 2x.1q 4r.2,b.2 n.l 1f.8 2f.1 2o.2 2u.1m 4p.2,a.1 o.m 1g.8 2f.1 2m.1 2o.1 2t.1m 4o.3,n.1 p.o 1e.b 2d.2 2h.1 2m.1u 4o.2,q.n 1f.b 2d.1 2f.4 2k.1y 4o.1,q.1 s.t 1p.1 2i.1y 4h.1,t.s 1o.4 2g.20,s.u 1n.1 2h.g 31.5 39.16,s.r 1l.1 2h.5 2n.1 2q.6 32.4 37.17 4h.2,s.r 2d.7 2m.1 2o.2 2s.4 2z.1 33.3 38.13 4g.1,s.p 2d.5 2m.1 2s.1 2v.c 39.x 47.3 4g.1,t.n 2e.4 2o.2 2t.1 2v.c 39.w 48.2,t.n 2i.5 30.16 49.2 4e.2,v.k 2e.9 30.16 4b.2,w.i 2d.d 2s.2 2z.18 4b.1,w.1 y.b 1b.2 2d.t 37.10,x.9 1d.1 2c.n 30.6 38.z,z.6 1d.1 2b.o 30.7 3b.v,10.5 2a.q 31.a 3g.p 46.1,11.4 1e.1 2a.q 32.a 3h.a 3s.b,11.5 19.1 1f.2 2a.r 32.9 3i.7 3s.7,13.7 1f.1 1k.1 2a.r 33.7 3j.5 3t.6 46.1,15.1 17.3 2a.s 33.5 3j.3 3t.1 3v.5 46.1,18.4 2a.t 34.2 3j.3 3v.6 46.2,1b.1 2a.u 37.1 3k.2 3v.1 3x.4 48.1,1b.1 1g.7 2b.w 3k.2 3v.1 3y.1 45.1 47.1,1d.1 1f.9 2b.w 3m.1 3v.1 47.2,1f.a 1q.1 2d.6 2k.m 3w.1 44.1 48.1,1f.d 2m.k 3u.1 3w.2 43.2,1f.e 2n.i 3v.3 42.3,1e.f 2n.g 3w.2 41.4,1e.i 2n.g 3w.2 41.3 46.1 4c.1 4e.2,1d.m 2o.e 3x.2 43.1 4c.6 4m.1,1d.n 2o.d 3z.1 4f.6 4n.1,1e.n 2p.d 41.2 4f.3 4j.1 4p.1,1f.l 2p.d 4k.1,1f.k 2p.d 4c.1 4h.1,1g.j 2o.e 36.1 49.1 4b.3 4h.1,1h.i 2o.e 35.2 48.7 4h.2,1j.f 2o.c 34.3 47.c,1j.f 2o.b 34.2 46.e,1j.e 2p.b 34.2 43.i,1j.c 2p.b 34.2 43.j,1j.b 2p.9 43.k,1i.c 2q.8 43.k,1i.b 2r.6 44.j,1i.a 2r.6 44.6 4c.a,1i.9 2r.2 44.2 4f.7,1i.7 4g.5,1h.8 4g.2 4j.1 4x.2,1h.6 4x.1,1h.5 4j.1 4w.1,1h.4 4u.2,1h.3 4t.2,1g.5,1g.4,1g.4 1n.2,1h.3,';
const landDots=()=>LAND.split(',').flatMap((row,i)=>row?row.split(' ').flatMap(run=>{const[a,n]=run.split('.').map(v=>parseInt(v,36));return Array.from({length:n},(_,k)=>[-179+(a+k)*2,82-i*2])}):[]);
function buildMap(S){
  const P=(lat,lon,h=0)=>new THREE.Vector3(lon/15,h,-(lat-12)/15);
  const g=new THREE.BufferGeometry().setFromPoints(landDots().map(([lon,lat])=>P(lat,lon)));
  S.group.add(new THREE.Points(g,new THREE.PointsMaterial({color:0x548bb3,size:.1})));
  const ring=(pos,color,speed,offset,size)=>{const m=new THREE.Mesh(new THREE.RingGeometry(.8,1,32),new THREE.MeshBasicMaterial({color,transparent:true,side:THREE.DoubleSide,depthWrite:false}));m.rotation.x=-Math.PI/2;m.position.copy(pos);m.scale.setScalar(size*.6);S.group.add(m);
    S.animate(t=>{const k=(t/speed+offset)%1;m.scale.setScalar(size*(.3+k));m.material.opacity=1-k})};
  const places=new Map();data.decisions.filter(isThreat).forEach(d=>{if(!d.geo)return;const k=d.geo.lat+','+d.geo.lon,o=places.get(k)||{geo:d.geo,n:0,worst:'low'};o.n++;if((RANK[d.severity]||0)>RANK[o.worst])o.worst=d.severity;places.set(k,o)});
  if(!places.size)S.label('No region estimates in this window',0,1,0,'node');
  [...places.values()].sort((a,b)=>b.n-a.n).slice(0,40).forEach((o,i)=>{const c=sevColor(o.worst),p=P(o.geo.lat,o.geo.lon,.04),name=o.geo.country||'Unknown';
    const dot=new THREE.Mesh(new THREE.SphereGeometry(.12+Math.min(o.n,30)*.004,16,12),mat(c));dot.position.copy(p);
    S.add(dot,`${name}\n${o.n} incidents · worst: ${o.worst}\nClick to view`,()=>{$('#search').value=o.geo.country||'';go('incidents');render()});
    ring(p,css(c),1400,i*.23,.8);S.label(`${name} · ${o.n}`,p.x,i%2?1.25:.55,p.z,'node')});
}

let dashboardStarted=false;
function startDashboard(){
  if(dashboardStarted){load();return}
  dashboardStarted=true;
  renderNavigation();go(location.hash.slice(1)||defaultPage());schedule();load();connectPush();
  try{
    makeScene('map',[0,13,10.5],[0,0,.4],buildMap);
    makeScene('skyline',[0,11,14.5],[0,.8,0],buildSkyline);
    makeScene('network',[0,11,15.5],[0,1,0],buildNetwork);
    makeScene('pipeline',[0,4.5,14],[0,1.2,0],buildPipeline);
    drawVisible();
    (function loop(t){requestAnimationFrame(loop);if(cfg.motion&&!document.hidden)scenes.forEach(s=>{if(s.host.offsetParent)s.frame(t)});else scenes.forEach(s=>{if(s.host.offsetParent)s.paint()})})(0);
  }catch(e){console.error(e);$$('.three').forEach(h=>h.innerHTML='<p class="empty">Three.js could not initialize. Tables and charts remain available.</p>')}
}
initializeAuth();
