import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";
import zlib from "node:zlib";

const SECRET = process.env.APP_SECRET || "change-me", ADMIN = process.env.ADMIN_PASSWORD || "admin";
const sign = u => u + "." + crypto.createHmac("sha256", SECRET).update(u).digest("hex");
const who = t => { if (!t) return null; const u = t.split(".")[0]; return sign(u) === t ? u : null };
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });
const unpack = z => JSON.parse(z[0] == "{" ? z : zlib.gunzipSync(Buffer.from(z, "base64")).toString());

export default async req => {
  const st = getStore({ name: "retention", consistency: "strong" }), b = await req.json();
  let cfg = await st.get("cfg", { type: "json" });
  // cfg.map = { "307": "Location name" }   cfg.ids = every 3-digit location ID seen in raw uploads
  // cfg.users[u].locs = location IDs that user may see
  if (!cfg) { cfg = { map: {}, ids: [], users: {}, active: null, archived: [] }; await st.setJSON("cfg", cfg) }
  cfg.map = cfg.map || {}; cfg.ids = cfg.ids || [];

  if (b.a === "login") {
    const u = (b.u || "").toLowerCase();
    if (u === "admin" && b.p === ADMIN) return J({ token: sign("admin"), role: "admin" });
    if (cfg.users[u] && cfg.users[u].pw === b.p) return J({ token: sign(u), role: "user" });
    return J({ error: "Invalid username or password" }, 401);
  }

  const u = who(b.t); if (!u) return J({ error: "Not logged in" }, 401);
  const adm = u === "admin", me = cfg.users[u];
  if (!adm && !me) return J({ error: "Not logged in" }, 401);
  const mine = new Set(adm ? [] : (me.locs || []));
  const okR = r => adm || mine.has(r.i);

  if (b.a === "cfg") {
    if (adm) return J(cfg);
    const map = {}; mine.forEach(i => { if (cfg.map[i]) map[i] = cfg.map[i] });
    return J({ locs: [...mine], map, active: cfg.active, archived: cfg.archived });
  }

  if (b.a === "month") {
    const z = await st.get("m_" + b.m); if (!z) return J({ rows: [], cols: [] });
    const m = unpack(z);
    if (!adm) m.rows = m.rows.filter(okR);
    return J({ z: zlib.gzipSync(JSON.stringify(m)).toString("base64") });
  }

  const ld = async m => { const z = await st.get("m_" + m); return z && unpack(z) };

  if (b.a === "pays") { const p = (await st.get("p_" + b.m, { type: "json" })) || []; return J(p.filter(okR)) }

  if (b.a === "pay") {
    const m = await ld(b.m); if (!m) return J({ error: "Month not found" }, 404);
    const row = m.rows.find(r => r.b === b.bn && r.c === b.cn); if (!row) return J({ error: "Number not found" }, 404);
    if (!okR(row)) return J({ error: "Not allowed for this location" }, 403);
    const L = row.s.length - 1, amt = Number(b.amt);
    if (L < 0 || row.s[L] !== "Suspended") return J({ error: "This number is not currently Suspended" }, 400);
    if (!(amt > 0) || !/^\d{4}-\d\d-\d\d$/.test(b.dt || "")) return J({ error: "Enter a payment amount and date" }, 400);
    const p = (await st.get("p_" + b.m, { type: "json" })) || [];
    row.s[L] = "Active by us"; row.ps = row.sd;
    p.push({ bn: row.b, cn: row.c, i: row.i, l: row.l, amt, dt: b.dt, sd: row.sd, sa: row.sa, by: u, at: new Date().toISOString() });
    await st.setJSON("p_" + b.m, p);
    await st.set("m_" + b.m, zlib.gzipSync(JSON.stringify(m)).toString("base64"));
    return J({ ok: 1 });
  }

  if (!adm) return J({ error: "Admin only" }, 403);
  if (b.a === "setcfg") { await st.setJSON("cfg", b.cfg); return J({ ok: 1 }) }
  if (b.a === "savemonth") { await st.set("m_" + b.m, b.z); return J({ ok: 1 }) }
  return J({ error: "Unknown action" }, 400);
};
export const config = { path: "/api" };
