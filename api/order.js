import { createHmac, timingSafeEqual } from "node:crypto";

// مفاتيح تيليغرام (نموذج تجريبي). غيّر السطر الأول فقط
const BOT_TOKEN = "8812598451:AAGeWCb5R_Du_zjNnSgsoEHVJmsfqEzG4qY";
const CHAT_ID = "8783776588";

function verifyToken(token, secret) {
  if (typeof token !== "string" || !secret) return null;
  const [data, sig, extra] = token.split(".");
  if (!data || !sig || extra !== undefined) return null;
  const expected = createHmac("sha256", secret).update(data).digest("base64url");
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  const [account, expires] = Buffer.from(data, "base64url").toString("utf8").split("|");
  const ms = Number(expires);
  if (!account || !Number.isFinite(ms) || Date.now() > ms) return null;
  return account;
}

export default async function handler(req, res) {
  const fail = (code, error) => res.status(code).json({ error });
  if (req.method !== "POST") return fail(405, "Method not allowed");

  const secret = process.env.AUTH_SECRET;
  if (!secret) return fail(500, "إعدادات الخادم ناقصة");

  const body = req.body && typeof req.body === "object" ? req.body : {};
  const { bike, price, pay, name, phone, shot } = body;
  if (![bike, pay, name, phone, shot].every(v => typeof v === "string" && v.trim()))
    return fail(400, "بيانات الطلب ناقصة");

  const account = verifyToken(body.token, secret);
  if (!account) return fail(401, "انتهت الجلسة");

  const photo = Buffer.from(shot.includes(",") ? shot.split(",")[1] : shot, "base64");
  if (!photo.length || photo.byteLength > 8 * 1024 * 1024)
    return fail(400, "صورة التحويل غير صالحة أو كبيرة");

  const priceText = Number(price) > 0 ? `${Number(price).toLocaleString("en-US")} أوقية` : "عند الطلب";
  const caption = [
    "طلب جديد",
    `الدراجة: ${bike.slice(0, 120)}`,
    `السعر: ${priceText}`,
    `الدفع: ${pay.slice(0, 40)}`,
    `الاسم: ${name.slice(0, 80)}`,
    `الهاتف: ${phone.slice(0, 30)}`,
    `الحساب: ${account}`
  ].join("\n").slice(0, 1000);

  const form = new FormData();
  form.append("chat_id", CHAT_ID);
  form.append("caption", caption);
  form.append("photo", new Blob([photo], { type: "image/jpeg" }), "shot.jpg");

  try {
    const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendPhoto`, { method: "POST", body: form });
    const data = await r.json().catch(() => null);
    if (!r.ok || !data?.ok) return fail(502, "تعذر إرسال الطلب إلى تيليغرام");
    return res.status(200).json({ ok: true });
  } catch {
    return fail(502, "فشل الاتصال بتيليغرام");
  }
}