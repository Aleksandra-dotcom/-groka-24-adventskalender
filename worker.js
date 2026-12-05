const COOKIE_NAME = "__Host-groka_session";
const SESSION_SECONDS = 7 * 24 * 60 * 60;

function loginPage(message = "") {
  return new Response(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#10251f">
<title>GROKA // 24 – Zugang</title>
<style>
:root{color-scheme:dark;--gold:#d7b66d;--cream:#f4ead5;--muted:#cbb98e}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at top,#29483a 0,#142b23 48%,#0b1713 100%);color:var(--cream);font-family:Georgia,serif}
main{width:min(100%,420px);padding:36px 26px;border:1px solid #b89b5b;border-radius:12px;background:#1b3429;box-shadow:0 12px 32px #0007;text-align:center}
h1{margin:0;color:var(--gold);font-size:clamp(28px,8vw,38px);font-weight:500;letter-spacing:.14em}
p{line-height:1.6;color:var(--muted)}
label{display:block;text-align:left;margin:24px 0 8px}
input{width:100%;padding:14px;border:1px solid #b89b5b;border-radius:7px;background:#10251f;color:var(--cream);font-size:16px}
button{width:100%;margin-top:16px;padding:14px;border:1px solid var(--gold);border-radius:7px;background:var(--gold);color:#18251e;font-size:15px;font-weight:bold;cursor:pointer}
.error{color:#ffd0c7;min-height:1.4em}
</style>
</head>
<body>
<main>
<h1>GROKA // 24</h1>
<p>Eine kleine Weihnachtsmission wartet auf dich. 🎄<br>Bitte gib das gemeinsame Passwort ein.</p>
<form method="post" action="/_groka/login">
<label for="password">Gemeinsames Passwort</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Kalender öffnen</button>
<p class="error" role="alert">${message}</p>
</form>
</main>
</body>
</html>`, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }
  });
}

function unauthorized() {
  return new Response("Nicht autorisiert", {
    status: 401,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }
  });
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const item = part.trim();
    const index = item.indexOf("=");
    if (index > -1 && item.slice(0, index) === name) {
      return item.slice(index + 1);
    }
  }
  return "";
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return bytesToBase64Url(new Uint8Array(signature));
}

async function validSession(request, secret) {
  const token = cookieValue(request, COOKIE_NAME);
  const separator = token.lastIndexOf(".");
  if (!token || separator < 1) return false;
  const payload = token.slice(0, separator);
  const signature = token.slice(separator + 1);
  const expiry = Number(payload);
  if (!Number.isSafeInteger(expiry) || expiry < Math.floor(Date.now() / 1000)) return false;
  const expected = await sign(payload, secret);
  const a = new TextEncoder().encode(signature);
  const b = new TextEncoder().encode(expected);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function passwordMatches(input, expected) {
  const encoder = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(input)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected))
  ]);
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

export default {
  async fetch(request, env) {
    if (!env.CALENDAR_PASSWORD || !env.SESSION_SECRET) {
      return new Response("Der Passwortschutz ist noch nicht fertig eingerichtet.", {
        status: 503,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }
      });
    }

    const url = new URL(request.url);

    if (url.pathname === "/_groka/login" && request.method === "POST") {
      const form = await request.formData();
      const password = String(form.get("password") || "");
      if (!(await passwordMatches(password, env.CALENDAR_PASSWORD))) {
        return loginPage("Das Passwort stimmt leider nicht. Versuch es noch einmal.");
      }
      const expiry = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
      const payload = String(expiry);
      const signature = await sign(payload, env.SESSION_SECRET);
      return new Response(null, {
        status: 303,
        headers: {
          "location": "/",
          "set-cookie": `${COOKIE_NAME}=${payload}.${signature}; Max-Age=${SESSION_SECONDS}; Path=/; Secure; HttpOnly; SameSite=Lax`,
          "cache-control": "no-store"
        }
      });
    }

    if (!(await validSession(request, env.SESSION_SECRET))) {
      if (request.method !== "GET" && request.method !== "HEAD") return unauthorized();
      return loginPage();
    }

    return env.ASSETS.fetch(request);
  }
};
