import { createHmac, timingSafeEqual } from "node:crypto";

function verifyToken(token, secret) {
  if (typeof token !== "string" || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  if (!data || !sig) return null;

  const expected = createHmac("sha256", secret).update(data).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  let decoded = "";
  try {
    decoded = Buffer.from(data, "base64url").toString("utf8");
  } catch {
    return null;
  }

  const [account, expires] = decoded.split("|");
  const expMs = Number(expires);
  if (!account || !Number.isFinite(expMs) || Date.now() > expMs) {
    return null;
  }
  return account;
}

// يرسل الطلب إلى بوت تيليغرام. المفاتيح تُضاف في إعدادات Vercel وليس هنا.
export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chat = process.env.TELEGRAM_CHAT_ID;
  const secret = process.env.AUTH_SECRET;

  if (!token || !chat || !secret) {
    return res.status(500).json({ error: "إعدادات الخادم ناقصة" });
  }

  const body = req.body && typeof req.body === "object" ? req.body : {};
  const { bike, price, pay, name, phone, shot } = body;

  if (![bike, pay, name, phone, shot].every(v => typeof v === "string" && v.trim())) {
    return res.status(400).json({ error: "بيانات الطلب ناقصة" });
  }

  const account = verifyToken(body.token, secret);
  if (!account) {
    return res.status(401).json({ error: "انتهت الجلسة" });
  }

  const cleanBase64 = shot.includes(",") ? shot.split(",")[1] : shot;
  const photoBuffer = Buffer.from(cleanBase64, "base64");
  if (!photoBuffer.length || photoBuffer.byteLength > 8 * 1024 * 1024) {
    return res.status(400).json({ error: "صورة التحويل غير صالحة أو كبيرة" });
  }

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
  form.append("chat_id", String(chat));
  form.append("caption", caption);
  form.append("photo", new Blob([photoBuffer], { type: "image/jpeg" }), "shot.jpg");

  try {
    const r = await fetch(`https://api.telegram.org/bot${token}/sendPhoto`, {
      method: "POST",
      body: form
    });
    const data = await r.json().catch(() => null);
    if (!r.ok || !data?.ok) {
      return res.status(502).json({ error: "تعذر إرسال الطلب إلى تيليغرام" });
    }
    return res.status(200).json({ ok: true });
  } catch {
    return res.status(502).json({ error: "فشل الاتصال بتيليغرام" });
  }
}