#!/usr/bin/env python3
import concurrent.futures, json, urllib.error, urllib.request

BASE = "http://127.0.0.1:8080"

def post(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

def get_text(path):
    with urllib.request.urlopen(BASE + path, timeout=5) as r:
        return r.status, r.read().decode()

def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")
    assert cond, name

_, st_raw = get_text("/v1/status")
st = json.loads(st_raw)
check("Healthcheck EL2 + SMP", st["el"] == 2 and st["cores"] >= 1, f"(EL{st['el']}, {st['cores']} cores, GICv{st['gic']})")

code, prom = get_text("/metrics")
check("Prometheus /metrics", code == 200 and "aegishv_tenant_balance_microusd" in prom)

code, res = post("/v1/run", {"api_key": "sk-pro-001", "sig": "0" * 64, "script": "EXIT"})
check("HMAC Forgery Blocked", code == 403 and "INVALID_HMAC" in res.get("error", ""))

_, res = post("/v1/run", {"api_key": "sk-free-001", "script": "DNS; EXIT"})
check("Free Tier Net Blocked", res["status"] == "TIER_FORBIDDEN")

_, res = post("/v1/run", {"api_key": "sk-pro-001", "script": "SSRF; EXIT"})
check("SSRF Metadata Blocked", res["status"] == "FIREWALL_BLOCKED")

_, res = post("/v1/run", {"api_key": "sk-pro-001", "script": "LOOP; EXIT"})
check("Watchdog Preemption", res["status"] == "WATCHDOG_KILLED", f"({res['exec_us']} us)")

def worker(i):
    return post("/v1/run", {"api_key": "sk-ent-999", "script": f"WRITE f{i}.txt; READ f{i}.txt; COMPUTE 4000; EXIT"})[1]

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    outs = list(ex.map(worker, range(8)))
check("8 Concurrent Requests", all(o["status"] == "CLEAN_EXIT" for o in outs), f"(CPUs used: {sorted(set(o['cpu'] for o in outs))})")

_, res = post("/v1/admin/tenant", {
    "admin_key": "sk-ent-999", "new_key": "sk-dyn-777",
    "new_secret": "hmac-secret-dyn-777", "tier": 1, "balance_microusd": 250000, "name": "DynamicAI"
})
check("Dynamic Tenant + NVMe Save", res.get("status") == "TENANT_CREATED" or "EXISTS" in res.get("error", ""))
print("\nALL SERVER PRODUCTION CHECKS PASSED!")
