// Cloudflare Pages Functions：同源 /api/* —— 挂在 pages.dev 下，手机电脑都能访问
// 需要 Pages 项目里绑定 D1（变量名 DB）和 SESSION_SECRET
const DEFAULT_SECRET = "net-quiz-session-secret-2026";

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Cache-Control": "no-store",
    },
  });
}

function b64urlEncode(str) {
  return btoa(unescape(encodeURIComponent(str))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return decodeURIComponent(escape(atob(str)));
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const bytes = new Uint8Array(sig);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function makeToken(name, secret) {
  const payload = b64urlEncode(JSON.stringify({ u: name, t: Date.now() }));
  return payload + "." + await sign(payload, secret);
}
async function verifyToken(request, secret) {
  const header = request.headers.get("Authorization") || "";
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const parts = m[1].split(".");
  if (parts.length !== 2) return null;
  if (await sign(parts[0], secret) !== parts[1]) return null;
  try { return JSON.parse(b64urlDecode(parts[0])).u || null; } catch (e) { return null; }
}
async function hashPwd(pwd, salt) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(salt + ":" + pwd));
  const bytes = new Uint8Array(digest);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;
  const secret = (env && env.SESSION_SECRET) || DEFAULT_SECRET;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      },
    });
  }

  try {
    const db = env && env.DB;
    if (!db) return json({ ok: false, msg: "D1 未绑定：请在 Pages 项目 Settings 里把变量 DB 绑到数据库 fuxiwangzhan" }, 500);

    if (path === "/api/health") return json({ ok: true, ts: Date.now(), via: "pages-functions" });

    if (path === "/api/register" && request.method === "POST") {
      const b = await request.json().catch(() => null);
      if (!b || !b.name || !b.pwd) return json({ ok: false, msg: "参数不完整" }, 400);
      const name = String(b.name).trim();
      const pwd = String(b.pwd);
      if (name.length < 2 || name.length > 16) return json({ ok: false, msg: "用户名需要 2~16 个字" }, 400);
      if (!/^[A-Za-z0-9_\u4e00-\u9fa5]+$/.test(name)) return json({ ok: false, msg: "用户名只能包含字母、数字、下划线或汉字" }, 400);
      if (pwd.length < 4) return json({ ok: false, msg: "密码至少 4 位" }, 400);
      const exists = await db.prepare("SELECT name FROM users WHERE name = ?").bind(name).first();
      if (exists) return json({ ok: false, msg: "用户名已被注册" }, 409);
      const salt = crypto.randomUUID();
      const pwdHash = await hashPwd(pwd, salt);
      await db.prepare("INSERT INTO users (name, pwd, salt, created) VALUES (?, ?, ?, ?)").bind(name, pwdHash, salt, Date.now()).run();
      return json({ ok: true, token: await makeToken(name, secret), name });
    }

    if (path === "/api/login" && request.method === "POST") {
      const b = await request.json().catch(() => null);
      if (!b || !b.name || !b.pwd) return json({ ok: false, msg: "参数不完整" }, 400);
      const name = String(b.name).trim();
      const row = await db.prepare("SELECT name, pwd, salt FROM users WHERE name = ?").bind(name).first();
      if (!row) return json({ ok: false, msg: "用户不存在" }, 404);
      if (await hashPwd(String(b.pwd), row.salt) !== row.pwd) return json({ ok: false, msg: "密码错误" }, 401);
      return json({ ok: true, token: await makeToken(name, secret), name });
    }

    if (path === "/api/data") {
      const user = await verifyToken(request, secret);
      if (!user) return json({ ok: false, msg: "未登录或登录已过期" }, 401);
      if (request.method === "GET") {
        const row = await db.prepare("SELECT data, updated_at FROM user_data WHERE user = ?").bind(user).first();
        return json({ ok: true, data: row ? JSON.parse(row.data) : null, updated_at: row ? row.updated_at : 0 });
      }
      if (request.method === "POST") {
        const b = await request.json().catch(() => null);
        if (!b || typeof b.data !== "object") return json({ ok: false, msg: "缺少 data" }, 400);
        await db.prepare(
          "INSERT INTO user_data (user, data, updated_at) VALUES (?, ?, ?) " +
          "ON CONFLICT(user) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at"
        ).bind(user, JSON.stringify(b.data), Date.now()).run();
        return json({ ok: true, updated_at: Date.now() });
      }
    }

    return json({ ok: false, msg: "not found" }, 404);
  } catch (e) {
    return json({ ok: false, msg: "服务器错误: " + (e && e.message || e) }, 500);
  }
}