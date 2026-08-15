/**
 * Cloudflare Worker: API для Mini App + раздача статики (опционально).
 *
 * Bindings:
 *   ARCHIVE  — KV namespace
 * Secrets / vars:
 *   BOT_TOKEN — токен бота (для проверки initData)
 *   UPLOAD_SECRET — секрет для загрузки с бота
 *
 * Бот заливает:
 *   PUT /sync  body: { user_id, dialogs, chats?: { peerId: messages[] } }
 *   Header: X-Archive-Key: UPLOAD_SECRET
 *
 * Mini App:
 *   GET /api/dialogs
 *   GET /api/chat/:peerId
 *   Header: X-Telegram-Init-Data
 */

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}

async function hmacSha256(key, message) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? enc.encode(key) : key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(message));
  return new Uint8Array(sig);
}

function hex(buf) {
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function validateInitData(initData, botToken) {
  if (!initData || !botToken) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) return null;
  params.delete("hash");
  const entries = [...params.entries()].sort(([a], [b]) => a.localeCompare(b));
  const dataCheck = entries.map(([k, v]) => `${k}=${v}`).join("\n");

  const secretKey = await hmacSha256("WebAppData", botToken);
  const calculated = hex(await hmacSha256(secretKey, dataCheck));
  if (!timingSafeEqual(calculated, hash)) return null;

  const userRaw = params.get("user");
  if (!userRaw) return null;
  try {
    return JSON.parse(userRaw);
  } catch {
    return null;
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "X-Telegram-Init-Data, X-Archive-Key, Content-Type",
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, PUT, POST, OPTIONS",
          "access-control-allow-headers": "X-Telegram-Init-Data, X-Archive-Key, Content-Type",
        },
      });
    }

    // Бот синхронизирует архив пользователя в KV
    if (request.method === "PUT" && url.pathname === "/sync") {
      const key = request.headers.get("X-Archive-Key");
      if (!env.UPLOAD_SECRET || key !== env.UPLOAD_SECRET) {
        return json({ error: "forbidden" }, 403);
      }
      const body = await request.json();
      const userId = body.user_id;
      if (!userId) return json({ error: "user_id required" }, 400);
      const payload = {
        dialogs: body.dialogs || [],
        chats: body.chats || {},
        updated_at: Date.now(),
      };
      await env.ARCHIVE.put(`user:${userId}`, JSON.stringify(payload), {
        expirationTtl: 60 * 60 * 24 * 30, // 30 дней
      });
      return json({ ok: true });
    }

    // Mini App API
    if (url.pathname === "/api/dialogs" || url.pathname.startsWith("/api/chat/")) {
      const initData =
        request.headers.get("X-Telegram-Init-Data") ||
        url.searchParams.get("initData") ||
        "";
      const user = await validateInitData(initData, env.BOT_TOKEN);
      if (!user?.id) return json({ error: "unauthorized" }, 401);

      const raw = await env.ARCHIVE.get(`user:${user.id}`);
      const data = raw ? JSON.parse(raw) : { dialogs: [], chats: {} };

      if (url.pathname === "/api/dialogs") {
        return json({ dialogs: data.dialogs || [] });
      }

      const peerId = url.pathname.split("/").pop();
      const chat = (data.chats && data.chats[peerId]) || {
        messages: [],
        total: 0,
        deleted: 0,
        edited: 0,
      };
      return json(chat);
    }

    return json({ service: "watchly-archive", ok: true });
  },
};
