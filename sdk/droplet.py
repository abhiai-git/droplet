import json, urllib.request
class Droplet:
    def __init__(self, base, api_key=None):
        self.base, self.key = base.rstrip("/"), api_key
    def _post(self, path, body):
        req = urllib.request.Request(self.base+path, data=json.dumps(body).encode(),
            headers={"Content-Type":"application/json", **({"X-API-Key":self.key} if self.key else {})})
        with urllib.request.urlopen(req) as r: return json.loads(r.read())
    def evaluate(self, fact, env="prod"): return self._post("/api/evaluate", {"fact":fact,"env":env})
    def policy(self, name, fact): return self._post("/api/policies/evaluate", {"name":name,"fact":fact})
    def dmn(self, table, fact): return self._post("/api/dmn/evaluate", {"table":table,"fact":fact})
