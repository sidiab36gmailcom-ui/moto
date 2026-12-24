// تسجيل وفتح حساب برقم الهاتف وكلمة السر. الحسابات محفوظة في Upstash Redis.
import { scryptSync, randomBytes, timingSafeEqual, createHmac } from "node:crypto";

async function redis(...cmd) {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const key = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  const r = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error("db");
  return j.result;
}
const hash = (pw, salt) => scryptSync(pw, salt, 32);
const sign = data => createHmac("sha256", process.env.AUTH_SECRET).update(data).digest("base64url");

export default async function handler(req, res) {
  const fail = (code, error) => res.status(code).json({ error });
  if (req.method !== "POST") return fail(405, "طلب غير صالح");
  if (!process.env.AUTH_SECRET) return fail(500, "إعدادات الخادم ناقصة");
  const { mode, phone, password, name } = req.body || {};
  if (!/^\d{8,15}$/.test(phone || "")) return fail(400, "رقم الهاتف غير صحيح");
  if (typeof password !== "string" || password.length < 6 || password.length > 100) return fail(400, "كلمة السر 6 أحرف على الأقل");
  try {
    const tries = await redis("INCR", `try:${phone}`);
    if (tries === 1) await redis("EXPIRE", `try:${phone}`, 900);
    if (tries > 10) return fail(429, "محاولات كثيرة، انتظر ربع ساعة");
    let user;
    if (mode === "register") {
      const salt = randomBytes(16).toString("hex");
      user = { name: String(name || "").slice(0, 80), salt, hash: hash(password, salt).toString("hex") };
      // NX يمنع فتح حسابين بنفس الرقم
      if (!(await redis("SET", `user:${phone}`, JSON.stringify(user), "NX"))) return fail(409, "هذا الرقم له حساب، سجّل الدخول");
    } else {
      user = JSON.parse(await redis("GET", `user:${phone}`));
      if (!user || !timingSafeEqual(hash(password, user.salt), Buffer.from(user.hash, "hex"))) return fail(401, "الرقم أو كلمة السر خطأ");
    }
    const data = Buffer.from(`${phone}|${Date.now() + 90 * 864e5}`).toString("base64url");
    res.status(200).json({ phone, name: user.name, token: `${data}.${sign(data)}` });
  } catch {
    fail(500, "تعذر الاتصال بقاعدة البيانات");
  }
}