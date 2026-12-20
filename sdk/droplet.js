export class Droplet {
  constructor(base, apiKey) { this.base = base.replace(/\/$/,""); this.key = apiKey; }
  async post(path, body) {
    const r = await fetch(this.base+path, {method:"POST",
      headers:{"Content-Type":"application/json", ...(this.key?{"X-API-Key":this.key}:{})},
      body: JSON.stringify(body)});
    if (!r.ok) throw new Error(await r.text()); return r.json();
  }
  evaluate(fact, env="prod") { return this.post("/api/evaluate", {fact, env}); }
  policy(name, fact) { return this.post("/api/policies/evaluate", {name, fact}); }
  dmn(table, fact) { return this.post("/api/dmn/evaluate", {table, fact}); }
}
