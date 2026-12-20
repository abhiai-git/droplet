import time
from droplet.engine import CompiledRules
rules=[{"name":f"r{i}","salience":i,"when":{"field":"x","op":">","value":i},"then":[{"add":"points","value":1}]} for i in range(100)]
compiled=CompiledRules(rules)
t=time.time(); n=5000
for _ in range(n): compiled.evaluate({"x":50})
print(f"{n} evals x 100 rules in {time.time()-t:.2f}s = {n/(time.time()-t):.0f} evals/s")
