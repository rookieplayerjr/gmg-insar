// GMG InSAR service worker: serves app/ by decrypting the files under d/ with the keys of the signed-in session.
// Session (written by the sign-in page) lives in IndexedDB "gmg-insar", store "s", key "session":
// {enc: CryptoKey AES-GCM, name: CryptoKey HMAC, kid, user, exp}. Without a valid session, app/ redirects to sign-in.
const te = new TextEncoder();
let S = null;
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
function idb(mode, f) {
  return new Promise((ok, bad) => { const q = indexedDB.open("gmg-insar", 1);
    q.onupgradeneeded = () => q.result.createObjectStore("s");
    q.onerror = () => bad(q.error);
    q.onsuccess = () => { const db = q.result, tx = db.transaction("s", mode), r = f(tx.objectStore("s"));
      tx.oncomplete = () => { db.close(); ok(r && r.result); }; tx.onerror = () => { db.close(); bad(tx.error); }; }; });
}
const getSession = () => idb("readonly", s => s.get("session"));
const dropSession = () => idb("readwrite", s => s.delete("session"));
async function session() {
  if (S && S.exp > Date.now()) return S;
  S = await getSession().catch(() => null);
  if (!S || !(S.exp > Date.now())) S = null;
  return S;
}
const MIME = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8",
  json: "application/json", geojson: "application/geo+json", csv: "text/csv; charset=utf-8", txt: "text/plain; charset=utf-8",
  png: "image/png", webp: "image/webp", jpg: "image/jpeg", jpeg: "image/jpeg", svg: "image/svg+xml" };
const mime = p => MIME[(p.split(".").pop() || "").toLowerCase()] || "application/octet-stream";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => { if (e.data === "reload") S = null; });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url), scope = new URL(self.registration.scope);
  if (u.origin !== scope.origin) return;                                   // map tiles etc.
  const rel = u.pathname.slice(scope.pathname.length);
  if (u.pathname.startsWith(scope.pathname) && (rel === "app" || rel.startsWith("app/"))) e.respondWith(serve(e.request, u, scope, rel));
});

async function serve(req, u, scope, rel) {
  if (rel === "app") rel = "app/";
  if (rel.endsWith("/")) rel += "index.html";
  rel = decodeURIComponent(rel);
  const toLogin = () => req.mode === "navigate"
    ? Response.redirect(scope.href + "?next=" + encodeURIComponent(u.pathname.slice(scope.pathname.length) + u.search), 302)
    : new Response("Sign in required", { status: 401 });
  const s = await session();
  if (!s) return toLogin();
  if (req.mode === "navigate") {                                            // site key replaced since sign-in -> sign in again
    const k = await fetch(scope.href + "kid.txt", { cache: "no-store" }).catch(() => null);
    if (k && k.ok && (await k.text()).trim() !== s.kid) { await dropSession().catch(() => 0); S = null; return toLogin(); }
  }
  const name = hex(await crypto.subtle.sign("HMAC", s.name, te.encode(rel))).slice(0, 32);
  const r = await fetch(scope.href + "d/" + name, { cache: "no-cache" });
  if (!r.ok) return new Response("Not found", { status: 404 });
  const buf = new Uint8Array(await r.arrayBuffer());
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12), additionalData: te.encode(rel) }, s.enc, buf.slice(12));
    return new Response(pt, { headers: { "Content-Type": mime(rel), "Cache-Control": "no-store" } });
  } catch (err) {
    await dropSession().catch(() => 0); S = null; return toLogin();
  }
}
