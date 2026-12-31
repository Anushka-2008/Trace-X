
import csv, io, json, re, sqlite3, uuid
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
import cv2, numpy as np

app = FastAPI(title="TRACE-X")
DB = "trace_x.db"

def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    return c

def init():
    c=connect()
    c.execute("CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, incident_id TEXT, event_type TEXT, timestamp TEXT, source TEXT, indicator TEXT, severity TEXT, summary TEXT, evidence TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,title TEXT,confidence INTEGER,status TEXT,created_at TEXT,summary TEXT)")
    if c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
        demo=[
        ("qr_scan","demo_qr.png","https://secure-login-example.invalid/verify","high","QR decoded to a suspicious example URL."),
        ("url_analysis","URL rules","secure-login-example.invalid","high","Credential-themed URL and reserved demo domain."),
        ("auth_failure","synthetic_auth.csv","student.demo","medium","Repeated failed sign-in attempts."),
        ("auth_success","synthetic_auth.csv","student.demo","high","Successful sign-in after failed attempts; verify session and MFA.")]
        for typ,src,ind,sev,summ in demo:
            c.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),"INC-DEMO-001",typ,datetime.now(timezone.utc).isoformat(),src,ind,sev,summ,json.dumps({"synthetic":True})))
        c.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?)",("INC-DEMO-001","Demo QR-to-auth signal correlation",76,"Needs analyst review",datetime.now(timezone.utc).isoformat(),"Synthetic signals are temporally related; this does not prove compromise."))
    c.commit(); c.close()
init()

def normalize(raw):
    raw=(raw or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://",raw): raw="https://"+raw
    p=urlparse(raw); host=(p.hostname or "").lower()
    path=re.sub("/{2,}","/",p.path or "/")
    return urlunparse((p.scheme.lower(),host,path,"",p.query,""))

def inspect(raw):
    norm=normalize(raw); p=urlparse(norm); host=p.hostname or ""; flags=[]; score=0
    checks=[(p.scheme!="https","Not using HTTPS",20),
      (bool(re.search(r"login|verify|secure|account|update|wallet|password",norm,re.I)),"Credential/account-action wording",20),
      (bool(re.search(r"bit\\.ly|tinyurl|t\\.co|is\\.gd",host)),"URL-shortener pattern (not expanded)",25),
      (bool(re.fullmatch(r"(\\d{1,3}\\.){3}\\d{1,3}",host)),"IP address used as hostname",25),
      (len(host)>35,"Unusually long hostname",10),
      (host.endswith((".invalid",".test",".example")),"Reserved demo/test domain",15)]
    for ok,label,points in checks:
        if ok: flags.append(label); score+=points
    if not host or "." not in host: flags.append("Incomplete or unusual hostname"); score+=15
    score=min(score,100); level="High" if score>=55 else "Medium" if score>=25 else "Low"
    return {"original":raw,"normalized":norm,"host":host,"risk_score":score,"risk_level":level,
      "signals":flags or ["No configured heuristic flags detected"],
      "note":"Heuristic triage only. No suspicious destination was opened or fetched."}

def add(typ,ts,src,indicator,sev,summary,evidence=None):
    c=connect(); eid=str(uuid.uuid4())
    c.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)",(eid,None,typ,ts,src,indicator,sev,summary,json.dumps(evidence or {})))
    c.commit(); c.close()

def correlate():
    c=connect()
    rows=[dict(x) for x in c.execute("SELECT * FROM events WHERE incident_id IS NULL ORDER BY timestamp")]
    groups=[]
    for r in rows:
        try: t=datetime.fromisoformat(r["timestamp"].replace("Z","+00:00"))
        except: continue
        found=None
        for g in groups:
            if abs((t-g["last"]).total_seconds())<=3600: found=g; break
        if found: found["rows"].append(r); found["last"]=max(found["last"],t)
        else: groups.append({"rows":[r],"first":t,"last":t})
    for g in groups:
        rr=g["rows"]; types={x["event_type"] for x in rr}
        if len(rr)<2: continue
        cross=bool(types & {"qr_scan","url_analysis"}) and bool(types & {"auth_success","auth_failure"})
        score=min(95,15+len(rr)*12+(25 if cross else 0)); iid="INC-"+uuid.uuid4().hex[:8].upper()
        title="QR/URL + authentication correlation" if cross else "Related signals — analyst review"
        summary="Signals occurred within 60 minutes. Correlation is not proof of compromise."
        c.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?)",(iid,title,score,"Needs analyst review",datetime.now(timezone.utc).isoformat(),summary))
        for r in rr: c.execute("UPDATE events SET incident_id=? WHERE id=?",(iid,r["id"]))
    c.commit()
    incidents=[dict(x) for x in c.execute("SELECT * FROM incidents ORDER BY created_at DESC")]
    c.close(); return incidents

@app.get("/",response_class=HTMLResponse)
def home(): return PAGE

@app.get("/api/overview")
def overview():
    c=connect(); ev=[dict(x) for x in c.execute("SELECT * FROM events ORDER BY timestamp DESC")]
    inc=[dict(x) for x in c.execute("SELECT * FROM incidents ORDER BY created_at DESC")]; c.close()
    return {"events":ev,"incidents":inc,"stats":{"events":len(ev),"incidents":len(inc),"high":sum(x["severity"]=="high" for x in ev)}}

@app.post("/api/analyze-url")
def analyze_url(url:str=Form(...)):
    d=inspect(url); add("url_analysis",datetime.now(timezone.utc).isoformat(),"manual URL input",d["host"],d["risk_level"].lower(),f"URL heuristic analysis: {d['risk_level']} ({d['risk_score']}/100)",d)
    correlate(); return d

@app.post("/api/scan-qr")
async def scan_qr(file:UploadFile=File(...)):
    data=await file.read(); img=cv2.imdecode(np.frombuffer(data,np.uint8),cv2.IMREAD_COLOR)
    if img is None: raise HTTPException(400,"Cannot read image. Upload PNG or JPG.")
    value,_,_=cv2.QRCodeDetector().detectAndDecode(img)
    if not value: raise HTTPException(422,"No readable QR code found.")
    d=inspect(value); ts=datetime.now(timezone.utc).isoformat()
    add("qr_scan",ts,file.filename or "QR upload",d["normalized"],d["risk_level"].lower(),"QR decoded; destination was not opened.",d)
    add("url_analysis",ts,"QR decoder",d["host"],d["risk_level"].lower(),f"Decoded URL risk: {d['risk_level']}.",d)
    correlate(); return {"decoded_value":value,**d}

@app.post("/api/upload-auth")
async def upload_auth(file:UploadFile=File(...)):
    raw=(await file.read()).decode("utf-8-sig",errors="replace"); reader=csv.DictReader(io.StringIO(raw))
    if not reader.fieldnames: raise HTTPException(400,"CSV needs column headers.")
    n=0
    for row in reader:
        x={str(k).lower().strip():str(v or "").strip() for k,v in row.items() if k}
        ts=x.get("timestamp") or x.get("time") or datetime.now(timezone.utc).isoformat()
        user=x.get("user") or x.get("username") or x.get("account") or "unknown"
        status=(x.get("status") or x.get("event") or x.get("result") or "unknown").lower()
        ip=x.get("ip") or x.get("source_ip") or "unknown"
        typ="auth_success" if "success" in status or "login_ok" in status else "auth_failure"
        add(typ,ts,file.filename or "auth CSV",user,"high" if typ=="auth_success" else "medium",f"{status} authentication for {user} from {ip}.",{"user":user,"status":status,"ip":ip})
        n+=1
    correlate(); return {"added":n,"message":f"Imported {n} authentication events and refreshed correlation."}

@app.post("/api/correlate")
def run_correlate(): return {"incidents":correlate()}

@app.get("/api/report")
def report():
    d=overview(); return JSONResponse({"product":"TRACE-X","generated_at":datetime.now(timezone.utc).isoformat(),"disclaimer":"Analyst-support prototype; correlation does not establish compromise.",**d})

@app.get("/api/export.csv")
def export_csv():
    c=connect(); rows=c.execute("SELECT id,incident_id,event_type,timestamp,source,indicator,severity,summary FROM events ORDER BY timestamp").fetchall(); c.close()
    s=io.StringIO(); w=csv.writer(s); w.writerow(["event_id","incident_id","event_type","timestamp","source","indicator","severity","summary"])
    for r in rows:w.writerow(list(r))
    return StreamingResponse(iter([s.getvalue()]),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=trace_x_events.csv"})

PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TRACE-X</title>
<style>
:root{--bg:#08111f;--p:#112139;--line:#29405b;--txt:#eaf2ff;--muted:#91a5bf;--cyan:#50d8e6;--red:#ff7087;--yellow:#ffd078;--green:#61d9a8}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% 0,#17314f,#08111f 45%);color:var(--txt);font:14px Segoe UI,Arial}header{padding:18px 4%;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;position:sticky;top:0;background:#08111fee}.brand{font-size:19px;font-weight:800;letter-spacing:2px}.brand small{display:block;font-size:9px;color:var(--muted);letter-spacing:1px}.online{color:var(--green);font-size:12px}main{max-width:1400px;margin:auto;padding:30px 4%}.hero{margin-bottom:22px}.tag{color:var(--cyan);font-size:11px;letter-spacing:2px}.hero h1{font-size:30px;margin:8px 0}.hero p,.sub{color:var(--muted);line-height:1.55}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:20px 0}.stat,.panel{background:linear-gradient(145deg,#142740,#0e1b2d);border:1px solid var(--line);border-radius:13px;padding:18px}.stat label{font-size:10px;color:var(--muted)}.stat strong{display:block;font-size:27px;margin:8px 0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:15px}.panel{margin-bottom:15px}.panel h2{font-size:15px;margin:0 0 5px}.tabs{display:flex;gap:7px;margin:14px 0}.tab,button{border:1px solid var(--line);border-radius:8px;padding:10px 13px;background:#0a1829;color:var(--txt);cursor:pointer}.tab.active,.primary{background:var(--cyan);color:#06121e;font-weight:800;border-color:var(--cyan)}input{width:100%;padding:12px;border:1px solid var(--line);background:#091727;color:white;border-radius:8px;margin:8px 0 13px}.result,.incident{background:#091727;border:1px solid var(--line);border-radius:9px;padding:13px;margin-top:12px;line-height:1.6}.result{display:none}.risk-high{color:var(--red)}.risk-medium{color:var(--yellow)}.risk-low{color:var(--green)}.pill{font-size:10px;padding:4px 8px;border-radius:20px;background:#253a54;color:var(--muted)}.event{padding:11px 0;border-bottom:1px solid #263a52;display:grid;grid-template-columns:85px 1fr auto;gap:9px}.event:last-child{border:0}.event small,.event p{color:var(--muted)}.event p{font-size:11px;margin:4px 0}.bar{height:6px;background:#293d56;border-radius:5px;margin:9px 0}.bar span{display:block;height:100%;background:var(--cyan);border-radius:5px}.graph{width:100%;height:220px;background:#091727;border:1px solid var(--line);border-radius:9px}.node{fill:#142c47;stroke:var(--cyan);stroke-width:1.5}.edge{stroke:#607d9c}.nt{fill:white;text-anchor:middle;font-size:10px}a{color:var(--cyan)}footer{text-align:center;color:var(--muted);font-size:11px;margin:25px 0;line-height:1.7}@media(max-width:850px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:1fr 1fr}.hero h1{font-size:24px}}
</style></head><body><header><div class="brand">TRACE-X<small>QUISHING-TO-INCIDENT INTELLIGENCE</small></div><div class="online">● LOCAL PROTOTYPE ONLINE</div></header>
<main><section class="hero"><div class="tag">SECURITY OPERATIONS / INVESTIGATION WORKSPACE</div><h1>From isolated signals to an explainable incident.</h1><p>Analyze QR and URL indicators, import authentication logs, and correlate evidence into a reviewable timeline. Suspicious destinations are never opened automatically.</p></section>
<div class="stats"><div class="stat"><label>COLLECTED EVENTS</label><strong id="se">—</strong><span class="sub">QR • URL • AUTH</span></div><div class="stat"><label>INCIDENT GROUPS</label><strong id="si">—</strong><span class="sub">Correlation candidates</span></div><div class="stat"><label>HIGH SEVERITY</label><strong id="sh">—</strong><span class="sub">Needs analyst review</span></div><div class="stat"><label>CORRELATION WINDOW</label><strong>60 min</strong><span class="sub">Prototype rule</span></div></div>
<div class="grid"><div><section class="panel"><h2>Signal intake</h2><p class="sub">Transparent rules and controlled sample data. Choose an input source.</p><div class="tabs"><button class="tab active" onclick="tab('url',this)">URL analysis</button><button class="tab" onclick="tab('qr',this)">QR decoder</button><button class="tab" onclick="tab('auth',this)">Auth logs</button></div>
<div id="url"><label>Paste URL or domain</label><input id="u" placeholder="https://example.com/login"><button class="primary" onclick="urlCheck()">Analyze URL</button></div>
<div id="qr" hidden><label>Upload QR image (PNG/JPG)</label><input id="q" type="file" accept="image/png,image/jpeg"><button class="primary" onclick="qrCheck()">Decode & analyze QR</button></div>
<div id="auth" hidden><label>Upload authentication CSV</label><input id="a" type="file" accept=".csv"><p class="sub">Columns: timestamp, user, status, ip</p><button class="primary" onclick="authCheck()">Import & correlate</button></div>
<div class="result" id="result"></div><p class="sub" id="msg"></p></section>
<section class="panel"><div style="display:flex;justify-content:space-between;gap:8px"><div><h2>Incident candidates</h2><p class="sub">Evidence groupings, not declarations of compromise.</p></div><button onclick="runCorr()">Run correlation</button></div><div id="incs"></div></section></div>
<div><section class="panel"><h2>Evidence relationship map</h2><p class="sub">Illustrative links between collected signal types.</p><svg class="graph" viewBox="0 0 500 220"><path class="edge" d="M90 65 L250 110 L410 65 M250 110 L250 190" fill="none" stroke-width="2"/><circle class="node" cx="90" cy="65" r="36"/><circle class="node" cx="250" cy="110" r="43"/><circle class="node" cx="410" cy="65" r="36"/><circle class="node" cx="250" cy="190" r="25"/><text class="nt" x="90" y="69">QR IMAGE</text><text class="nt" x="250" y="106">URL / DOMAIN</text><text class="nt" x="250" y="120">INDICATOR</text><text class="nt" x="410" y="69">AUTH LOG</text><text class="nt" x="250" y="194">TIMELINE</text></svg><p class="sub">A temporal match increases investigative relevance but does not establish causation.</p></section>
<section class="panel"><div style="display:flex;justify-content:space-between"><div><h2>Investigation timeline</h2><p class="sub">Latest events with source traceability.</p></div><a href="/api/export.csv">Export CSV ↓</a></div><div id="events"></div></section>
<section class="panel"><h2>Analyst next checks</h2><ul class="sub" style="line-height:1.9;padding-left:18px"><li>Verify whether credentials were submitted.</li><li>Compare source IP, device and normal login baseline.</li><li>Check MFA outcome and session/token activity.</li><li>Validate domain using an approved threat-intelligence source.</li><li>Preserve original email, QR image and log timestamps.</li></ul><a href="/api/report" target="_blank">Open analyst JSON report ↗</a></section></div></div>
<footer>TRACE-X • Controlled evaluation prototype • Synthetic demo data included<br>Scores prioritize investigation; they are not probabilities. No live URL fetching or automatic response action.</footer></main>
<script>
async function req(u,o={}){let r=await fetch(u,o),d=await r.json();if(!r.ok)throw Error(d.detail||"Request failed");return d}
function say(t){document.getElementById("msg").textContent=t}
function tab(t,b){["url","qr","auth"].forEach(x=>document.getElementById(x).hidden=x!==t);document.querySelectorAll(".tab").forEach(x=>x.classList.remove("active"));b.classList.add("active");document.getElementById("result").style.display="none"}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function show(d){let e=document.getElementById("result");e.style.display="block";e.innerHTML=`<b>Risk: <span class="risk-${d.risk_level.toLowerCase()}">${d.risk_level} (${d.risk_score}/100)</span></b><br><b>Normalized URL:</b> ${esc(d.normalized)}<br><b>Host:</b> ${esc(d.host)}<br><b>Signals:</b><ul>${d.signals.map(x=>"<li>"+esc(x)+"</li>").join("")}</ul><small>${esc(d.note)}</small>`}
async function urlCheck(){try{let f=new FormData();f.append("url",document.getElementById("u").value);show(await req("/api/analyze-url",{method:"POST",body:f}));say("Analysis saved as an evidence event.");load()}catch(e){say(e.message)}}
async function qrCheck(){try{let f=new FormData(),v=document.getElementById("q").files[0];if(!v)throw Error("Choose a QR image.");f.append("file",v);let d=await req("/api/scan-qr",{method:"POST",body:f});show(d);say("Decoded: "+d.decoded_value+" (destination not opened).");load()}catch(e){say(e.message)}}
async function authCheck(){try{let f=new FormData(),v=document.getElementById("a").files[0];if(!v)throw Error("Choose a CSV file.");f.append("file",v);let d=await req("/api/upload-auth",{method:"POST",body:f});say(d.message);load()}catch(e){say(e.message)}}
async function runCorr(){try{await req("/api/correlate",{method:"POST"});say("Correlation completed.");load()}catch(e){say(e.message)}}
async function load(){try{let d=await req("/api/overview");se.textContent=d.stats.events;si.textContent=d.stats.incidents;sh.textContent=d.stats.high;events.innerHTML=d.events.slice(0,14).map(x=>`<div class="event"><small>${esc(new Date(x.timestamp).toLocaleTimeString())}</small><div><b>${esc(x.event_type.replaceAll("_"," ").toUpperCase())}</b><p>${esc(x.summary)}<br>Source: ${esc(x.source)}</p></div><span class="pill">${esc(x.severity)}</span></div>`).join("");incs.innerHTML=d.incidents.map(x=>`<div class="incident"><b>${esc(x.title)}</b><p class="sub">${esc(x.id)} • ${esc(x.summary)}</p><small>Evidence priority score: ${x.confidence}/100</small><div class="bar"><span style="width:${x.confidence}%"></span></div></div>`).join("")||"<p class='sub'>No candidates yet.</p>"}catch(e){say(e.message)}}load();
</script></body></html>"""
