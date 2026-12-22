#!/usr/bin/env python3
import base64, hashlib, hmac, json, os, socket, ssl, subprocess, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NET_HOST, NET_PORT, FALLBACK_PORT = "127.0.0.1", 9001, 9000
SECRETS = {"sk-free-001": "hmac-secret-free-001", "sk-pro-001": "hmac-secret-pro-001", "sk-ent-999": "hmac-secret-ent-999"}
_nonce_ts = int(time.time() * 1000)
_ts_lock = threading.Lock()

def next_ts() -> str:
    global _nonce_ts
    with _ts_lock: _nonce_ts += 1; return str(_nonce_ts)

def sign_hmac(api_key: str, ts: str, payload: str) -> str:
    return hmac.new(SECRETS.get(api_key, "invalid").encode(), f"{ts}:{payload}".encode(), hashlib.sha256).hexdigest()

def tls_egress_proxy():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.bind(("127.0.0.1", 9002))
    while True:
        data, addr = sock.recvfrom(1024); url = data.decode("utf-8", errors="ignore").strip()
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "AegisHV/1.2.0"}), timeout=3) as r:
                sock.sendto(r.read(1200), addr)
        except Exception as e: sock.sendto(f"PROXY_ERR:{e}".encode()[:400], addr)

def query_hv(cmd_line: str) -> dict:
    payload = (cmd_line.strip() + "\n").encode("utf-8")
    for port in (NET_PORT, FALLBACK_PORT):
        try:
            with socket.create_connection((NET_HOST, port), timeout=10) as s:
                s.sendall(payload); buf = b""
                while not buf.endswith(b"\n"):
                    ch = s.recv(4096)
                    if not ch: break
                    buf += ch
            raw = buf.decode("utf-8", errors="replace").strip()
            if raw: return json.loads(raw)
        except Exception: continue
    return {"error": "HYPERVISOR_UNREACHABLE", "code": 502}

def format_prometheus() -> str:
    st = query_hv("STATUS_JSON"); bl = query_hv("BILLING")
    lines = [
        "# HELP aegishv_cpu_cores_online Online ARM64 EL2 SMP cores",
        "# TYPE aegishv_cpu_cores_online gauge",
        f"aegishv_cpu_cores_online {st.get('cores', 0)}",
        "# HELP aegishv_pmm_used_pages Used 4KB physical memory pages",
        "# TYPE aegishv_pmm_used_pages gauge",
        f"aegishv_pmm_used_pages {st.get('pmm_used', 0)}",
        "# HELP aegishv_nvme_saves_total NVMe persistent ledger writes",
        "# TYPE aegishv_nvme_saves_total counter",
        f"aegishv_nvme_saves_total {bl.get('nvme_saves', 0)}",
        "# HELP aegishv_tenant_balance_microusd Tenant credit balance",
        "# TYPE aegishv_tenant_balance_microusd gauge",
    ]
    for t in bl.get("tenants", []):
        k = t["api_key"]
        lines.append(f'aegishv_tenant_balance_microusd{{api_key="{k}"}} {t["balance_microusd"]}')
        lines.append(f'aegishv_tenant_runs_total{{api_key="{k}"}} {t["total_runs"]}')
        lines.append(f'aegishv_tenant_blocked_attacks_total{{api_key="{k}"}} {t["blocked_attacks"]}')
    return "\n".join(lines) + "\n"

DASHBOARD_HTML = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AegisHV v1.2.0 Server Console</title><style>
body{background:#0b1020;color:#e2e8f0;font-family:system-ui,monospace;margin:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.card{background:#131b31;border:1px solid #263459;border-radius:10px;padding:14px}
h1{font-size:20px;color:#38bdf8;margin:0 0 12px}h2{font-size:13px;color:#94a3b8;margin:0 0 8px;text-transform:uppercase}
table{width:100%;border-collapse:collapse;font-size:12px}td,th{padding:5px;border-bottom:1px solid #1e293b;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}input,button{background:#0f172a;color:#fff;border:1px solid #334155;padding:7px;border-radius:6px}
button{background:#0284c7;border:none;cursor:pointer;font-weight:bold}a{color:#38bdf8}
</style></head><body><h1>AegisHV v1.2.0 — Production Server Console (<a href="/metrics">/metrics</a>)</h1>
<div class="grid"><div class="card"><h2>Hypervisor Silicon</h2><div id="sys">Loading...</div></div>
<div class="card"><h2>HMAC-SHA256 Playground</h2>
<input id="key" value="sk-pro-001" style="width:100px"><input id="scr" value="COMPUTE 8000; EXIT" style="width:55%">
<button onclick="runCmd()">RUN</button><pre id="out" style="font-size:11px;color:#a5f3fc;white-space:pre-wrap"></pre></div></div><br>
<div class="grid"><div class="card"><h2>NVMe-Persistent Tenant Ledger</h2><table id="bill"></table></div>
<div class="card"><h2>EL2 Flight Recorder</h2><table id="aud"></table></div></div>
<script>
async function runCmd(){
 const r=await fetch('/v1/run',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({api_key:document.getElementById('key').value,script:document.getElementById('scr').value})});
 document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2); refresh();
}
async function refresh(){
 const s=await (await fetch('/v1/status')).json(), b=await (await fetch('/v1/billing')).json();
 document.getElementById('sys').innerHTML=`Mode: <b>EL${s.el}</b> | GIC: <b>v${s.gic}</b> | Cores: <b>${s.cores}</b><br>NIC: <b>${s.nic}</b> | PMM: <b>${s.pmm_used}/${s.pmm_total}</b><br>NVMe DB Loaded: <b>${b.nvme_loaded?'YES':'INIT'}</b> | Saves: <b>${b.nvme_saves}</b>`;
 document.getElementById('bill').innerHTML='<tr><th>Tenant</th><th>uUSD</th><th>Runs</th><th>Attacks</th></tr>'+(b.tenants||[]).map(t=>`<tr><td>${t.api_key}</td><td class="ok">${t.balance_microusd}</td><td>${t.total_runs}</td><td class="bad">${t.blocked_attacks}</td></tr>`).join('');
 document.getElementById('aud').innerHTML='<tr><th>us</th><th>CPU</th><th>VM</th><th>Event</th></tr>'+(s.audit||[]).slice().reverse().map(a=>`<tr><td>${a.ts_us}</td><td>${a.cpu}</td><td>${a.vmid}</td><td>${a.event}</td></tr>`).join('');
}
refresh(); setInterval(refresh, 1500);
</script></body></html>"""

class AegisHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, code: int, payload: dict):
        body = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/":
            b = DASHBOARD_HTML.encode("utf-8"); self.send_response(200); self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path == "/metrics":
            b = format_prometheus().encode("utf-8"); self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path == "/v1/billing": self._send(200, query_hv("BILLING"))
        elif self.path == "/v1/status":  self._send(200, query_hv("STATUS_JSON"))
        else: self._send(404, {"error": "NOT_FOUND"})
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8") or "{}")
        key = data.get("api_key", "")
        if self.path == "/v1/run":
            scr = data.get("script", "EXIT").replace("\n", "; "); ts = next_ts()
            res = query_hv(f"AUTH_RUN {key} {ts} {data.get('sig') or sign_hmac(key, ts, scr)} {scr}")
            self._send(res.get("code", 200), res)
        elif self.path == "/v1/run_wasm":
            hx = base64.b64decode(data.get("wasm_b64", "")).hex(); ts = next_ts()
            res = query_hv(f"AUTH_WASM {key} {ts} {data.get('sig') or sign_hmac(key, ts, hx)} {hx}")
            self._send(res.get("code", 200), res)
        elif self.path == "/v1/run_batch":
            res = query_hv(f"RUN_BATCH {key} {data.get('script','EXIT').replace(chr(10),'; ')}")
            self._send(res.get("code", 200), res)
        elif self.path == "/v1/admin/tenant":
            nk, ns = data["new_key"], data["new_secret"]
            res = query_hv(f"ADMIN_ADD_TENANT {data['admin_key']} {nk} {ns} {int(data.get('tier',1))} {int(data.get('balance_microusd',100000))} {data.get('name','Custom')}")
            if res.get("status") == "TENANT_CREATED": SECRETS[nk] = ns
            self._send(res.get("code", 200), res)
        elif self.path == "/v1/topup":
            res = query_hv(f"TOPUP {key} {int(data.get('microusd',0))}")
            self._send(res.get("code", 200), res)
        else: self._send(404, {"error": "NOT_FOUND"})

if __name__ == "__main__":
    threading.Thread(target=tls_egress_proxy, daemon=True).start()
    threading.Thread(target=lambda: ThreadingHTTPServer(("127.0.0.1", 8080), AegisHandler).serve_forever(), daemon=True).start()
    print("AegisHV v1.2.0 Dashboard : http://127.0.0.1:8080 | Prometheus: /metrics")
    try:
        if not os.path.exists("server.crt"):
            subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                            "-keyout","server.key","-out","server.crt","-days","365","-nodes","-subj","/CN=aegishv.local"], stderr=subprocess.DEVNULL)
        https = ThreadingHTTPServer(("127.0.0.1", 8443), AegisHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("server.crt", "server.key")
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        print("AegisHV v1.2.0 TLS API   : https://127.0.0.1:8443")
        https.serve_forever()
    except Exception:
        while True: time.sleep(60)
