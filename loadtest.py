"""Load test: python3 loadtest.py http://localhost:8080 API_KEY [n]"""
import sys, time, json, urllib.request, concurrent.futures
base, key = sys.argv[1], sys.argv[2]; n = int(sys.argv[3]) if len(sys.argv) > 3 else 500
def one(_):
    req = urllib.request.Request(base + "/api/evaluate",
        data=json.dumps({"fact": {"order": {"total": 6000}}}).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key})
    t = time.time()
    with urllib.request.urlopen(req, timeout=10) as r: r.read()
    return time.time() - t
t = time.time()
with concurrent.futures.ThreadPoolExecutor(20) as ex:
    lat = sorted(ex.map(one, range(n)))
print(f"{n} reqs in {time.time()-t:.2f}s = {n/(time.time()-t):.0f} rps, p50 {lat[n//2]*1000:.0f}ms p95 {lat[int(n*.95)]*1000:.0f}ms")
