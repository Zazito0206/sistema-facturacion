
const SESSION_DURATION = 31 * 24 * 60 * 60;
const COOKIE_NAME = "sf_session";

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function decodeBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function sign(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payload)
  );

  return base64url(new Uint8Array(signature));
}

async function verifyToken(token, secret) {
  try {
    const [payload, signature] = token.split(".");
    if (!payload || !signature) return null;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64url(signature),
      new TextEncoder().encode(payload)
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(decodeBase64url(payload))
    );

    if (!session.exp || session.exp <= Math.floor(Date.now() / 1000)) {
      return null;
    }

    return session;
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith(name + "="));

  return item ? item.slice(name.length + 1) : null;
}

async function getSession(request, env) {
  if (!env.SESSION_SECRET) return null;

  const token = getCookie(request, COOKIE_NAME);
  if (!token) return null;

  return verifyToken(token, env.SESSION_SECRET);
}

function cookieHeader(value, maxAge) {
  return `${COOKIE_NAME}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/estado" && request.method === "GET") {
    return json({ sistema: "Sistema de Facturación", estado: "funcionando" });
  }

  if (url.pathname === "/api/login" && request.method === "POST") {
    if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
      return json({ error: "Falta configurar la seguridad en Cloudflare." }, 500);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Solicitud no válida." }, 400);
    }

    const username = String(body.username || "");
    const password = String(body.password || "");

    if (
      username !== env.ADMIN_USERNAME ||
      password !== env.ADMIN_PASSWORD
    ) {
      return json({ error: "Usuario o contraseña incorrectos." }, 401);
    }

    const now = Math.floor(Date.now() / 1000);
    const payload = base64url(
      new TextEncoder().encode(JSON.stringify({
        sub: env.ADMIN_USERNAME,
        iat: now,
        exp: now + SESSION_DURATION
      }))
    );

    const signature = await sign(payload, env.SESSION_SECRET);
    const token = `${payload}.${signature}`;

    return json(
      { ok: true, usuario: env.ADMIN_USERNAME, expiraEnDias: 31 },
      200,
      {
        "Set-Cookie": cookieHeader(token, SESSION_DURATION),
        "Cache-Control": "no-store"
      }
    );
  }

  if (url.pathname === "/api/logout" && request.method === "POST") {
    return json(
      { ok: true },
      200,
      {
        "Set-Cookie": cookieHeader("", 0),
        "Cache-Control": "no-store"
      }
    );
  }

  if (url.pathname === "/api/me" && request.method === "GET") {
    const session = await getSession(request, env);

    if (!session) {
      return json({ autenticado: false }, 401, {
        "Cache-Control": "no-store"
      });
    }

    return json({
      autenticado: true,
      usuario: session.sub,
      expira: session.exp
    }, 200, {
      "Cache-Control": "no-store"
    });
  }

  if (url.pathname.startsWith("/api/")) {
    const session = await getSession(request, env);

    if (!session) {
      return json({ error: "Sesión no válida. Inicia sesión nuevamente." }, 401);
    }

    return json({ error: "Ruta API no encontrada." }, 404);
  }

  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    const apiResponse = await handleApi(request, env, url);
    if (apiResponse) return apiResponse;

    return env.ASSETS.fetch(request);
  }
};
