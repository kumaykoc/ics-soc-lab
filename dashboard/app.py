import os
import json
import subprocess
from datetime import datetime
from flask import Flask, jsonify, request, render_template_string

APP_TITLE = "ICS-LAB SOC Dashboard"
CAMPAIGNS_PATH = "/soc/campaigns/campaigns.json"
IOC_PATH = "/soc/ioc_feed.json"
RISK_PATH = "/soc/risk_report.json"
CAMPAIGN_BUILDER = "/home/kocak/campaign_builder.py"
PYTHON_BIN = os.environ.get("DASH_PYTHON", "/usr/bin/python3")

app = Flask(__name__)

HTML = r"""<!doctype html>
<html>
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>ICS-LAB SOC</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;}
body{background:#0d1117;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:13px;}
.dash{padding:16px;min-height:100vh;}
.header{display:flex;align-items:center;gap:12px;margin-bottom:16px;border-bottom:1px solid #21262d;padding-bottom:12px;}
.header h1{font-size:15px;font-weight:500;letter-spacing:.05em;}
.dot{width:8px;height:8px;border-radius:50%;background:#3fb950;animation:pulse 2s infinite;}
@keyframes pulse{0%,100%{opacity:1;}50%{opacity:.4;}}
.badge{font-size:10px;padding:2px 8px;border-radius:4px;background:#161b22;border:1px solid #30363d;color:#8b949e;}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:16px;}
.metric{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:12px;}
.metric .label{font-size:10px;color:#8b949e;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px;}
.metric .value{font-size:22px;font-weight:500;}
.metric .sub{font-size:10px;color:#8b949e;margin-top:2px;}
.v-critical{color:#f85149;}.v-high{color:#ff7b72;}.v-medium{color:#d29922;}.v-low{color:#3fb950;}.v-blue{color:#58a6ff;}.v-white{color:#e6edf3;}
.panels{display:grid;grid-template-columns:1fr 1fr;gap:12px;}
.panel{background:#161b22;border:1px solid #21262d;border-radius:8px;overflow:hidden;}
.panel-header{display:flex;align-items:center;justify-content:space-between;padding:10px 14px;border-bottom:1px solid #21262d;}
.panel-title{font-size:11px;font-weight:500;color:#8b949e;text-transform:uppercase;letter-spacing:.08em;}
.refresh-btn{font-size:10px;color:#58a6ff;cursor:pointer;background:none;border:none;font-family:inherit;}
.refresh-btn:hover{color:#79c0ff;}
table{width:100%;border-collapse:collapse;}
th{font-size:10px;color:#8b949e;text-transform:uppercase;letter-spacing:.06em;padding:8px 14px;text-align:left;border-bottom:1px solid #21262d;}
td{padding:7px 14px;border-bottom:1px solid #161b22;font-size:12px;color:#c9d1d9;vertical-align:middle;}
tr:last-child td{border-bottom:none;}
tr:hover td{background:#1c2128;}
.risk-pill{display:inline-block;font-size:10px;padding:2px 7px;border-radius:4px;font-weight:500;}
.risk-CRITICAL{background:#3d1a1a;color:#f85149;border:1px solid #5a1f1f;}
.risk-HIGH{background:#2d1f1a;color:#ff7b72;border:1px solid #4a2b20;}
.risk-MEDIUM{background:#2d2516;color:#d29922;border:1px solid #4a3b1a;}
.risk-LOW{background:#182318;color:#3fb950;border:1px solid #1f3d1f;}
.attr-tag{font-size:10px;color:#58a6ff;}
.feed{height:320px;overflow-y:auto;}
.feed-item{display:flex;gap:10px;padding:8px 14px;border-bottom:1px solid #21262d;align-items:flex-start;}
.feed-item:last-child{border-bottom:none;}
.feed-time{font-size:10px;color:#8b949e;white-space:nowrap;min-width:70px;}
.feed-sig{font-size:11px;color:#e6edf3;}
.feed-src{font-size:10px;color:#8b949e;margin-top:2px;}
.feed-dot{width:6px;height:6px;border-radius:50%;margin-top:4px;flex-shrink:0;}
.fd-critical{background:#f85149;}.fd-high{background:#ff7b72;}.fd-medium{background:#d29922;}.fd-low{background:#3fb950;}
.empty{padding:20px 14px;color:#8b949e;font-size:12px;text-align:center;}
.score-bar{display:flex;align-items:center;gap:6px;}
.score-track{flex:1;height:3px;background:#21262d;border-radius:2px;overflow:hidden;}
.score-fill{height:100%;border-radius:2px;}
.ip-mono{font-family:ui-monospace,monospace;font-size:11px;}
.panel-full{grid-column:1 / -1;}
.ts{font-size:10px;color:#8b949e;}
</style>
</head>
<body>
<div class="dash">
  <div class="header">
    <div class="dot"></div>
    <h1>ICS-LAB SOC</h1>
    <span class="badge" id="timeBadge">--:--:--</span>
    <button class="refresh-btn" onclick="loadAll(true)">↺ yenile</button>
  </div>
  <div class="metrics">
    <div class="metric"><div class="label">Campaigns</div><div class="value v-white" id="mCamps">—</div><div class="sub" id="mCampsSub">yükleniyor</div></div>
    <div class="metric"><div class="label">Critical</div><div class="value v-critical" id="mCrit">—</div><div class="sub">risk seviyesi</div></div>
    <div class="metric"><div class="label">Attacker IPs</div><div class="value v-blue" id="mIPs">—</div><div class="sub">benzersiz kaynak</div></div>
    <div class="metric"><div class="label">Attributed</div><div class="value v-medium" id="mAttr">—</div><div class="sub">atfedilen</div></div>
  </div>
  <div class="panels">
    <div class="panel">
      <div class="panel-header"><span class="panel-title">Aktif kampanyalar</span><span class="ts" id="campTs">—</span></div>
      <table><thead><tr><th>Kaynak IP</th><th>Risk</th><th>Skor</th><th>Tipler</th></tr></thead>
      <tbody id="campBody"><tr><td colspan="4" class="empty">Yükleniyor...</td></tr></tbody></table>
    </div>
    <div class="panel">
      <div class="panel-header"><span class="panel-title">Incident feed</span><span class="ts">canlı</span></div>
      <div class="feed" id="feedBody"><div class="empty">Alert bekleniyor...</div></div>
    </div>
    <div class="panel panel-full">
      <div class="panel-header"><span class="panel-title">Saldırgan IP'ler &amp; attribution</span><span class="ts" id="attrTs">—</span></div>
      <table><thead><tr><th>IP</th><th>Kampanya</th><th>Max risk</th><th>Saldırı tipleri</th><th>Atıf</th><th>İlk görülme</th><th>Son görülme</th></tr></thead>
      <tbody id="attrBody"><tr><td colspan="7" class="empty">Yükleniyor...</td></tr></tbody></table>
    </div>
  </div>
</div>
<script>
let allCamps=[];let feedItems=[];
function fmt(ts){if(!ts)return'—';try{return new Date(ts).toLocaleTimeString('tr-TR',{hour:'2-digit',minute:'2-digit',second:'2-digit'});}catch(e){return'—';}}
function fmtDate(ts){if(!ts)return'—';try{return new Date(ts).toLocaleDateString('tr-TR',{month:'short',day:'numeric'});}catch(e){return ts.slice(0,10);}}
function scoreColor(s){if(s>=80)return'#f85149';if(s>=60)return'#ff7b72';if(s>=40)return'#d29922';return'#3fb950';}
function typesShort(tc){if(!tc)return'—';return Object.entries(tc).map(([k,v])=>k.replace('ics_','').replace(/_/g,' ')+'('+v+')').join(' ');}
async function loadCampaigns(force=false){
  try{
    const r=await fetch('/api/campaigns?scope=current&force='+(force?'1':'0'),{cache:'no-store'});
    const d=await r.json();
    allCamps=(d.campaigns||[]).slice(0,50);
    renderCampaigns();renderAttribution();updateMetrics();
    document.getElementById('campTs').innerText=fmt(new Date().toISOString());
    document.getElementById('attrTs').innerText=fmt(new Date().toISOString());
  }catch(e){document.getElementById('campBody').innerHTML='<tr><td colspan="4" class="empty">API hatası: '+e.message+'</td></tr>';}
}
function renderCampaigns(){
  const tb=document.getElementById('campBody');
  if(!allCamps.length){tb.innerHTML='<tr><td colspan="4" class="empty">Kampanya yok</td></tr>';return;}
  tb.innerHTML=allCamps.slice(0,15).map(c=>{
    const s=c.risk_score??0;const fill=scoreColor(s);
    const attr=c.is_attributed?'<span class="attr-tag"> ⬡ atıflı</span>':'';
    return'<tr><td><span class="ip-mono">'+c.src_ip+'</span>'+attr+'</td><td><span class="risk-pill risk-'+c.risk+'">'+c.risk+'</span></td><td><div class="score-bar"><span style="min-width:28px;font-size:11px;">'+s+'</span><div class="score-track"><div class="score-fill" style="width:'+s+'%;background:'+fill+'"></div></div></div></td><td style="font-size:10px;color:#8b949e;">'+typesShort(c.type_counts)+'</td></tr>';
  }).join('');
}
function renderAttribution(){
  const tb=document.getElementById('attrBody');
  const byIP={};
  allCamps.forEach(c=>{
    const ip=c.src_ip;
    if(!byIP[ip])byIP[ip]={campaigns:0,maxScore:0,maxRisk:'LOW',types:new Set(),attributed:0,first:c.start,last:c.end};
    const b=byIP[ip];b.campaigns++;
    if((c.risk_score??0)>b.maxScore){b.maxScore=c.risk_score;b.maxRisk=c.risk;}
    Object.keys(c.type_counts||{}).forEach(t=>b.types.add(t));
    if(c.is_attributed)b.attributed++;
    if(c.start<b.first)b.first=c.start;if(c.end>b.last)b.last=c.end;
  });
  const rows=Object.entries(byIP).sort((a,b)=>b[1].maxScore-a[1].maxScore);
  if(!rows.length){tb.innerHTML='<tr><td colspan="7" class="empty">Veri yok</td></tr>';return;}
  tb.innerHTML=rows.map(([ip,d])=>{
    const types=[...d.types].map(t=>t.replace('ics_','').replace(/_/g,' ')).join(', ');
    const attrB=d.attributed>0?'<span class="risk-pill risk-MEDIUM">'+d.attributed+'/'+d.campaigns+'</span>':'<span style="color:#8b949e">—</span>';
    return'<tr><td><span class="ip-mono">'+ip+'</span></td><td style="color:#e6edf3;">'+d.campaigns+'</td><td><span class="risk-pill risk-'+d.maxRisk+'">'+d.maxRisk+' '+d.maxScore+'</span></td><td style="font-size:10px;color:#8b949e;">'+types+'</td><td>'+attrB+'</td><td class="ts">'+fmtDate(d.first)+'</td><td class="ts">'+fmtDate(d.last)+'</td></tr>';
  }).join('');
}
function updateMetrics(){
  document.getElementById('mCamps').innerText=allCamps.length;
  document.getElementById('mCrit').innerText=allCamps.filter(c=>c.risk==='CRITICAL').length;
  document.getElementById('mIPs').innerText=new Set(allCamps.map(c=>c.src_ip)).size;
  document.getElementById('mAttr').innerText=allCamps.filter(c=>c.is_attributed).length;
  document.getElementById('mCampsSub').innerText=allCamps.filter(c=>c.risk==='CRITICAL').length+' kritik';
}
function addFeedItem(sig,src,risk){
  const now=new Date().toISOString();
  feedItems.unshift({time:now,sig,src,risk});
  if(feedItems.length>50)feedItems=feedItems.slice(0,50);
  renderFeed();
}
function renderFeed(){
  const el=document.getElementById('feedBody');
  if(!feedItems.length){el.innerHTML='<div class="empty">Alert bekleniyor...</div>';return;}
  el.innerHTML=feedItems.map(f=>{
    const r=(f.risk||'low').toUpperCase();
    const dc=r==='CRITICAL'?'fd-critical':r==='HIGH'?'fd-high':r==='MEDIUM'?'fd-medium':'fd-low';
    return'<div class="feed-item"><div class="feed-dot '+dc+'"></div><div><div class="feed-sig">'+f.sig+'</div><div class="feed-src">'+f.src+' · '+fmt(f.time)+'</div></div></div>';
  }).join('');
}
async function pollFeed(){
  try{
    const r=await fetch('/api/campaigns?scope=current',{cache:'no-store'});
    const d=await r.json();
    (d.campaigns||[]).slice(0,5).forEach(c=>{
      Object.keys(c.type_counts||{}).forEach(t=>{
        if(!feedItems.find(f=>f.sig===t&&f.src===c.src_ip))
          addFeedItem(t.replace(/_/g,' '),c.src_ip,c.risk);
      });
    });
  }catch(e){}
}
function tick(){document.getElementById('timeBadge').innerText=new Date().toLocaleTimeString('tr-TR');}
async function loadAll(force=false){await loadCampaigns(force);await pollFeed();}
loadAll(true);setInterval(loadAll,10000);setInterval(tick,1000);tick();
</script>
</body>
</html>"""

def run_campaign_builder(scope):
    args = [PYTHON_BIN, CAMPAIGN_BUILDER]
    if scope == "all":
        args.append("--all")
    subprocess.run(args, check=False)

def read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

@app.get("/")
def index():
    return render_template_string(HTML, title=APP_TITLE)

@app.get("/api/campaigns")
def api_campaigns():
    scope = request.args.get("scope", "current").strip().lower()
    if scope not in ("current", "all"):
        scope = "current"
    force = request.args.get("force", "0") == "1"
    if force:
        run_campaign_builder(scope)
    data = read_json(CAMPAIGNS_PATH, {"campaigns": [], "events_loaded": 0})
    data["scope_mode"] = scope
    data["served_at"] = datetime.utcnow().isoformat() + "Z"
    return jsonify(data)

@app.get("/api/ioc")
def api_ioc():
    return jsonify(read_json(IOC_PATH, {"items": []}))

@app.get("/api/risk")
def api_risk():
    return jsonify(read_json(RISK_PATH, {"assets": []}))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8088)
