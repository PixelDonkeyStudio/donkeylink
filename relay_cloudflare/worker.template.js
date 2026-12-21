// DonkeyLink blind relay on Cloudflare Workers + Durable Objects.
// 盲中继：只存密文信封，几分钟过期，看不到内容。
// Deploy: npx wrangler deploy  (see README.md in this folder)
// The phone page HTML is injected by build_worker.py from relay_web.py.
const PAGE = __PAGE_JSON__;
const MAX_BODY = 1600000;
const TTL_MS = 300000;
const MAX_QUEUE = 100;

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    },
  });
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

export class RelayChannel {
  constructor(state) {
    this.state = state;
    this.waiters = [];
  }

  async load() {
    if (!this.data) {
      this.data = (await this.state.storage.get("data")) || null;
    }
    return this.data;
  }

  async save() {
    await this.state.storage.put("data", this.data);
  }

  prune() {
    const cutoff = Date.now() - TTL_MS;
    for (const box of ["agent", "client"]) {
      this.data[box] = this.data[box].filter((m) => m.ts >= cutoff);
    }
  }

  notify() {
    const waiters = this.waiters;
    this.waiters = [];
    for (const resolve of waiters) resolve();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const auth = (request.headers.get("Authorization") || "")
      .replace(/^Bearer\s+/i, "");
    if (request.method === "POST" && url.pathname === "/register") {
      const body = await request.json();
      const data = await this.load();
      if (!data) {
        this.data = { authHash: body.auth_hash, seq: 0, agent: [], client: [] };
        await this.save();
        return json({ ok: true });
      }
      return data.authHash === body.auth_hash
        ? json({ ok: true })
        : json({ error: "channel owned by another agent" }, 409);
    }
    const data = await this.load();
    if (!data) return json({ error: "unknown channel" }, 404);
    const isAgent = auth && (await sha256Hex(auth)) === data.authHash;
    if (request.method === "POST" && url.pathname === "/messages") {
      const body = await request.json();
      if (!["agent", "client"].includes(body.box)
          || typeof body.body !== "string" || body.body.length > MAX_BODY) {
        return json({ error: "bad message" }, 400);
      }
      if (body.box === "client" && !isAgent) {
        return json({ error: "bad channel auth" }, 403);
      }
      this.prune();
      if (data[body.box].length >= MAX_QUEUE) {
        return json({ error: "mailbox full" }, 429);
      }
      data.seq += 1;
      data[body.box].push({ seq: data.seq, ts: Date.now(), body: body.body });
      await this.save();
      this.notify();
      return json({ ok: true, seq: data.seq });
    }
    if (request.method === "GET" && url.pathname === "/messages") {
      const box = url.searchParams.get("box");
      const after = parseInt(url.searchParams.get("after") || "0", 10);
      const wait = Math.min(
        parseFloat(url.searchParams.get("wait") || "0") || 0, 30);
      if (!["agent", "client"].includes(box)) {
        return json({ error: "bad box" }, 400);
      }
      if (box === "agent" && !isAgent) {
        return json({ error: "bad channel auth" }, 403);
      }
      const deadline = Date.now() + wait * 1000;
      while (true) {
        this.prune();
        if (box === "agent") {
          data.agent = data.agent.filter((m) => m.seq > after);
        }
        const messages = data[box].filter((m) => m.seq > after).slice(0, 20);
        if (messages.length || Date.now() >= deadline) {
          await this.save();
          return json({ messages });
        }
        await new Promise((resolve) => {
          this.waiters.push(resolve);
          setTimeout(resolve, Math.max(50, deadline - Date.now()));
        });
        await this.load();
      }
    }
    return json({ error: "not found" }, 404);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return json({ ok: true });
    if (url.pathname === "/" || url.pathname === "/p") {
      return new Response(PAGE, {
        headers: { "Content-Type": "text/html; charset=utf-8",
                   "Cache-Control": "no-store" },
      });
    }
    if (url.pathname === "/healthz") {
      return json({ ok: true, service: "donkeylink-relay" });
    }
    if (request.method === "POST" && url.pathname === "/v1/channels") {
      const body = await request.clone().json().catch(() => null);
      if (!body || typeof body.channel_id !== "string"
          || body.channel_id.length < 16 || body.channel_id.length > 64
          || typeof body.auth_hash !== "string"
          || body.auth_hash.length !== 64) {
        return json({ error: "bad channel registration" }, 400);
      }
      const stub = env.RELAY.get(env.RELAY.idFromName(body.channel_id));
      return stub.fetch(new Request("https://relay/register", {
        method: "POST", body: JSON.stringify(body),
        headers: { "Content-Type": "application/json" },
      }));
    }
    const match = url.pathname.match(/^\/v1\/channels\/([A-Za-z0-9_-]{16,64})\/messages$/);
    if (match) {
      const stub = env.RELAY.get(env.RELAY.idFromName(match[1]));
      const target = new URL("https://relay/messages");
      target.search = url.search;
      return stub.fetch(new Request(target, request));
    }
    return json({ error: "not found" }, 404);
  },
};
