import { createHmac, timingSafeEqual } from "node:crypto";

async function redis(...cmd) {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) throw new Error("DB_MISSING");
  const r = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(cmd)
  });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error("DB_ERR");
  return j.result;
}

function checkSecret(req) {
  const adminSecret = process.env.ADMIN_SECRET;
  const authSecret = process.env.AUTH_SECRET;
  const provided = String(req.headers["x-admin-key"] || req.body?.adminKey || "");
  if (!adminSecret || !provided) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(adminSecret);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;

  if (req.body?.token && authSecret) {
    const [data, sig] = String(req.body.token).split(".");
    if (!data || !sig) return false;
    const exp = createHmac("sha256", authSecret).update(data).digest("base64url");
    if (sig.length !== exp.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(exp))) return false;
  }
  return true;
}

export default async function handler(req, res) {
  try {
    if (req.method === "GET") {
      const raw = await redis("GET", "moto:catalog_v1");
      return res.status(200).json(raw ? JSON.parse(raw) : { prices: {}, photos: {} });
    }
    if (req.method === "POST") {
      if (!checkSecret(req)) return res.status(401).json({ error: "صلاحية الأدمن غير صحيحة" });
      const prices = req.body?.prices && typeof req.body.prices === "object" ? req.body.prices : {};
      const photos = req.body?.photos && typeof req.body.photos === "object" ? req.body.photos : {};
      await redis("SET", "moto:catalog_v1", JSON.stringify({ prices, photos }));
      return res.status(200).json({ ok: true });
    }
    return res.status(405).end();
  } catch (e) {
    if (e.message === "DB_MISSING") return res.status(500).json({ error: "إعدادات الخادم ناقصة" });
    return res.status(500).json({ error: "خطأ في قاعدة البيانات" });
  }
}