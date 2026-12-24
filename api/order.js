import { createHmac } from "node:crypto";

// يرسل الطلب إلى بوت تيليغرام. المفاتيح تُضاف في إعدادات Vercel وليس هنا.
export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).end();
  const { TELEGRAM_BOT_TOKEN: token, TELEGRAM_CHAT_ID: chat } = process.env;
  const { bike, price, pay, name, phone, shot } = req.body || {};
  if (!token || !chat) return res.status(500).end();
  if (![bike, pay, name, phone, shot].every(v => typeof v === "string" && v)) return res.status(400).end();
  // التأكد أن الطلب من حساب مسجل
  const [data, sig] = String(req.body.token || "").split(".");
  if (!data || !process.env.AUTH_SECRET || sig !== createHmac("sha256", process.env.AUTH_SECRET).update(data).digest("base64url")) return res.status(401).end();
  const [account, expires] = Buffer.from(data, "base64url").toString().split("|");
  if (Date.now() > Number(expires)) return res.status(401).end();
  const form = new FormData();
  form.append("chat_id", chat);
  form.append("caption", `طلب جديد\nالدراجة: ${bike}\nالسعر: ${Number(price) || "عند الطلب"}\nالدفع: ${pay}\nالاسم: ${name}\nالهاتف: ${phone}\nالحساب: ${account}`.slice(0, 1000));
  form.append("photo", new Blob([Buffer.from(shot, "base64")], { type: "image/jpeg" }), "shot.jpg");
  const r = await fetch(`https://api.telegram.org/bot${token}/sendPhoto`, { method: "POST", body: form });
  res.status(r.ok ? 200 : 502).end();
}