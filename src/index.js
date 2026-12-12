
const SESSION_DURATION = 31 * 24 * 60 * 60;
const COOKIE_NAME = "sf_session";
const HASH_ITERATIONS = 100000;

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function hashPassword(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: HASH_ITERATIONS, hash: "SHA-256" },
    key,
    256
  );

  return `pbkdf2$${HASH_ITERATIONS}$${base64url(salt)}$${base64url(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterations, saltText, expected] = stored.split("$");
    if (algorithm !== "pbkdf2") return false;

    const salt = decodeBase64url(saltText);
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations: Number(iterations),
        hash: "SHA-256"
      },
      key,
      256
    );

    const actual = base64url(new Uint8Array(bits));
    return actual === expected;
  } catch {
    return false;
  }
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

function cookieHeader(value, maxAge) {
  return `${COOKIE_NAME}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function getSession(request, env) {
  if (!env.SESSION_SECRET) return null;
  const token = getCookie(request, COOKIE_NAME);
  if (!token) return null;
  return verifyToken(token, env.SESSION_SECRET);
}

async function requireRole(request, env, roles) {
  const session = await getSession(request, env);

  if (!session) {
    return { error: json({ error: "Sesión no válida." }, 401) };
  }

  if (!roles.includes(session.role)) {
    return {
      error: json({
        error: "No tienes permiso para realizar esta acción."
      }, 403)
    };
  }

  return { session };
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/estado" && request.method === "GET") {
    return json({ sistema: "Mi Torno", estado: "funcionando" });
  }

  if (url.pathname === "/api/login" && request.method === "POST") {
    if (!env.DB || !env.SESSION_SECRET) {
      return json({
        error: "Falta configurar la base de datos o la seguridad."
      }, 500);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Solicitud no válida." }, 400);
    }

    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!username || !password) {
      return json({ error: "Escribe usuario y contraseña." }, 400);
    }

    let user = await env.DB.prepare(
      "SELECT id, username, password_hash, role, active FROM users WHERE username = ?"
    ).bind(username).first();

    // Crear el primer ADMIN usando las credenciales iniciales de Cloudflare.
    if (!user && env.ADMIN_USERNAME && env.ADMIN_PASSWORD) {
      const count = await env.DB.prepare(
        "SELECT COUNT(*) AS total FROM users"
      ).first();

      if (Number(count.total) === 0) {
        const initialHash = await hashPassword(env.ADMIN_PASSWORD);

        await env.DB.prepare(
          "INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?, ?, 'admin')"
        ).bind(env.ADMIN_USERNAME, initialHash).run();

        user = await env.DB.prepare(
          "SELECT id, username, password_hash, role, active FROM users WHERE username = ?"
        ).bind(username).first();
      }
    }

    if (!user || !user.active || !(await verifyPassword(password, user.password_hash))) {
      return json({ error: "Usuario o contraseña incorrectos." }, 401);
    }

    const now = Math.floor(Date.now() / 1000);

    const payload = base64url(
      new TextEncoder().encode(JSON.stringify({
        uid: user.id,
        sub: user.username,
        role: user.role,
        iat: now,
        exp: now + SESSION_DURATION
      }))
    );

    const token = `${payload}.${await sign(payload, env.SESSION_SECRET)}`;

    return json(
      {
        ok: true,
        usuario: user.username,
        rol: user.role,
        expiraEnDias: 31
      },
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
      rol: session.role,
      expira: session.exp
    }, 200, {
      "Cache-Control": "no-store"
    });
  }

  if (!url.pathname.startsWith("/api/")) return null;

  // Crear usuario CAJA. Solo ADMIN puede hacerlo.
  if (url.pathname === "/api/users" && request.method === "POST") {
    const auth = await requireRole(request, env, ["admin"]);
    if (auth.error) return auth.error;

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Solicitud no válida." }, 400);
    }

    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!/^[a-zA-Z0-9_-]{3,30}$/.test(username)) {
      return json({
        error: "El usuario debe tener entre 3 y 30 caracteres y usar letras, números, guion o guion bajo."
      }, 400);
    }

    if (password.length < 10) {
      return json({
        error: "La contraseña debe tener al menos 10 caracteres."
      }, 400);
    }

    const passwordHash = await hashPassword(password);

    try {
      await env.DB.prepare(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'caja')"
      ).bind(username, passwordHash).run();
    } catch {
      return json({
        error: "Ese usuario ya existe o no pudo crearse."
      }, 409);
    }

    return json({
      ok: true,
      usuario: username,
      rol: "caja"
    }, 201);
  }

  // Consultar facturas activas. ADMIN y CAJA pueden verlas.
  if (url.pathname === "/api/settings" && ["GET", "PUT"].includes(request.method)) {
    const auth = await requireRole(request, env, ["admin", "caja"]);
    if (auth.error) return auth.error;
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS business_settings (setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL)").run();
    if (request.method === "GET") {
      const result = await env.DB.prepare("SELECT setting_key, setting_value FROM business_settings").all();
      return json({ settings: Object.fromEntries(result.results.map(row => [row.setting_key, row.setting_value])) });
    }
    if (auth.session.role !== "admin") return json({ error: "Solo administración puede cambiar estos datos." }, 403);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Solicitud no válida." }, 400); }
    const keys = ["owner", "address", "phone", "nit", "nrc", "activity"];
    const values = keys.map(key => String(body[key] || "").trim().slice(0, 180));
    const statements = keys.map((key, index) => env.DB.prepare("INSERT INTO business_settings (setting_key, setting_value) VALUES (?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value").bind(key, values[index]));
    await env.DB.batch(statements);
    return json({ ok: true, settings: Object.fromEntries(keys.map((key, index) => [key, values[index]])) });
  }

  if (url.pathname === "/api/verify-link" && request.method === "GET") {
    const auth = await requireRole(request, env, ["admin", "caja"]);
    if (auth.error) return auth.error;
    const number = String(url.searchParams.get("numero") || "");
    if (!number || number.length > 80) return json({ error: "Código no válido." }, 400);
    const signature = await sign("verify:" + number, env.SESSION_SECRET);
    const verifyUrl = new URL("/verificar", request.url);
    verifyUrl.searchParams.set("numero", number);
    verifyUrl.searchParams.set("firma", signature);
    return json({ url: verifyUrl.toString() }, 200, { "Cache-Control": "no-store" });
  }

  if (url.pathname === "/api/invoices" && request.method === "GET") {
    const auth = await requireRole(request, env, ["admin", "caja"]);
    if (auth.error) return auth.error;

    await env.DB.prepare("CREATE TABLE IF NOT EXISTS invoice_payments (invoice_id INTEGER PRIMARY KEY, payment_method TEXT NOT NULL)").run();
    const result = await env.DB.prepare(`
      SELECT i.*, u.username AS creado_por,
        p.username AS cobrado_por, ip.payment_method
      FROM invoices i
      JOIN users u ON u.id = i.created_by
      LEFT JOIN users p ON p.id = i.paid_by
      LEFT JOIN invoice_payments ip ON ip.invoice_id = i.id
      WHERE i.archived_at IS NULL
      ORDER BY i.id DESC
    `).all();

    return json({ facturas: result.results });
  }

  // Archivar todo el historial activo. Solo ADMIN.
  // Las facturas se conservan en la base de datos.
  if (url.pathname === "/api/invoices/archive" && request.method === "POST") {
    const auth = await requireRole(request, env, ["admin"]);
    if (auth.error) return auth.error;

    const result = await env.DB.prepare(`
      UPDATE invoices
      SET archived_at = CURRENT_TIMESTAMP
      WHERE archived_at IS NULL
    `).run();

    return json({
      ok: true,
      archivadas: result.meta.changes || 0
    });
  }

  // Crear factura. Solo ADMIN.
  if (url.pathname === "/api/invoices" && request.method === "POST") {
    const auth = await requireRole(request, env, ["admin"]);
    if (auth.error) return auth.error;

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Solicitud no válida." }, 400);
    }

    const customer = String(body.customerName || "").trim();
    const description = String(body.description || "").trim();
    const total = Number(body.totalCents);
    const subtotal = Number(body.subtotalCents ?? total);
    const vat = Number(body.vatCents ?? 0);
    const vatIncluded = body.vatIncluded ? 1 : 0;
    const date = String(
      body.invoiceDate || new Date().toISOString().slice(0, 10)
    );

    const validDate = /^\d{4}-\d{2}-\d{2}$/.test(date) &&
      !Number.isNaN(Date.parse(date + "T00:00:00Z")) &&
      new Date(date + "T00:00:00Z").toISOString().slice(0, 10) === date;
    const expectedVat = vatIncluded ? Math.round(subtotal * 0.13) : 0;

    if (
      !customer ||
      customer.length > 120 ||
      !description ||
      description.length > 1000 ||
      !validDate ||
      !Number.isSafeInteger(total) ||
      !Number.isSafeInteger(subtotal) ||
      !Number.isSafeInteger(vat) ||
      subtotal <= 0 ||
      vat < 0 ||
      vat !== expectedVat ||
      total !== subtotal + vat
    ) {
      return json({
        error: "Revisa el cliente, descripción, fecha y cantidades de la orden."
      }, 400);
    }

    const invoiceNumber = `MT-${Date.now()}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;

    await env.DB.prepare(`
      INSERT INTO invoices (
        invoice_number, invoice_date, customer_name, description,
        subtotal_cents, vat_cents, total_cents, vat_included, created_by
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      invoiceNumber,
      date,
      customer,
      description,
      subtotal,
      vat,
      total,
      vatIncluded,
      auth.session.uid
    ).run();

    return json({
      ok: true,
      numero: invoiceNumber
    }, 201);
  }

  // Marcar como pagada. Solo CAJA.
  const payMatch = url.pathname.match(/^\/api\/invoices\/(\d+)\/pay$/);

  if (payMatch && request.method === "PATCH") {
    const auth = await requireRole(request, env, ["caja"]);
    if (auth.error) return auth.error;

    let body;
    try { body = await request.json(); } catch { body = {}; }
    const paymentMethod = String(body.paymentMethod || "Efectivo").trim().slice(0, 80);
    if (!paymentMethod) return json({ error: "Indica el método de pago." }, 400);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS invoice_payments (invoice_id INTEGER PRIMARY KEY, payment_method TEXT NOT NULL)").run();
    const result = await env.DB.prepare(`
      UPDATE invoices
      SET status = 'paid', paid_by = ?, paid_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND status = 'pending'
        AND archived_at IS NULL
    `).bind(
      auth.session.uid,
      Number(payMatch[1])
    ).run();

    if (!result.meta.changes) {
      return json({
        error: "La factura no existe, está archivada o ya no está pendiente."
      }, 409);
    }

    await env.DB.prepare("INSERT INTO invoice_payments (invoice_id, payment_method) VALUES (?, ?) ON CONFLICT(invoice_id) DO UPDATE SET payment_method = excluded.payment_method")
      .bind(Number(payMatch[1]), paymentMethod).run();

    return json({ ok: true });
  }

  // Anular factura. Solo ADMIN.
  const cancelMatch = url.pathname.match(/^\/api\/invoices\/(\d+)\/cancel$/);

  if (cancelMatch && request.method === "PATCH") {
    const auth = await requireRole(request, env, ["admin"]);
    if (auth.error) return auth.error;

    const result = await env.DB.prepare(`
      UPDATE invoices
      SET status = 'cancelled'
      WHERE id = ?
        AND status = 'pending'
        AND archived_at IS NULL
    `).bind(Number(cancelMatch[1])).run();

    if (!result.meta.changes) {
      return json({
        error: "La factura no existe, está archivada o no está pendiente."
      }, 409);
    }

    return json({ ok: true });
  }

  return json({ error: "Ruta API no encontrada." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/verificar" && request.method === "GET") {
      const number = String(url.searchParams.get("numero") || "");
      const signature = String(url.searchParams.get("firma") || "");
      const expected = number ? await sign("verify:" + number, env.SESSION_SECRET || "") : "";
      if (!number || !signature || signature !== expected) return new Response("Código de consulta inválido.", { status: 400, headers: { "Content-Type": "text/plain; charset=utf-8" } });
      const invoice = await env.DB.prepare("SELECT invoice_number, invoice_date, customer_name, total_cents, status FROM invoices WHERE invoice_number = ?").bind(number).first();
      const safe = value => String(value ?? "").replace(/[&<>\"]/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" }[char]));
      const html = invoice
        ? `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Consulta de orden | Mi Torno</title><body style="font:16px system-ui;max-width:520px;margin:40px auto;padding:20px;color:#172334"><h1>MI TORNO</h1><h2>Consulta de comprobante interno</h2><p>Este documento no es fiscal.</p><p><b>Código:</b> ${safe(invoice.invoice_number)}</p><p><b>Fecha:</b> ${safe(invoice.invoice_date)}</p><p><b>Cliente:</b> ${safe(invoice.customer_name)}</p><p><b>Total:</b> $${(Number(invoice.total_cents) / 100).toFixed(2)}</p><p><b>Estado:</b> ${safe(invoice.status)}</p></body></html>`
        : "<!doctype html><html lang=\"es\"><meta charset=\"utf-8\"><p>No se encontró la orden.</p></html>";
      return new Response(html, { status: invoice ? 200 : 404, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
    }
    const apiResponse = await handleApi(request, env, url);

    if (apiResponse) return apiResponse;

    return env.ASSETS.fetch(request);
  }
};


