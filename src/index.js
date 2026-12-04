// Stateless GitHub sign-in broker for the Quarto peer-review extension.
//
//   GET  /login      Validates state/origin and redirects to GitHub using this Worker's GITHUB_CLIENT_ID
//   GET  /callback   GitHub redirects here; validated bounce back to the site
//   POST /token      { code, code_verifier, repo, repo_id, ticket } -> token (+ optional anon_pass)
//   POST /anon/pass  Bearer <access_token> + { repo, repoId } -> { anon_pass, expires }
//
// Env:
//   GITHUB_CLIENT_ID (var), GITHUB_CLIENT_SECRET (secret)
//   Optional anonymous pass issuer:
//     SIGNIN_ANON_KEY (secret), ANON_ISSUER_PRIVATE_KEY (secret, Ed25519 PKCS#8 PEM),
//     ANON_ISSUER (var, default "quarto-opr-signin"), ANON_ISSUER_KID (var, default "v1")

const GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
const API = "https://api.github.com";
const UA = "quarto-peer-review-auth";
// owner/name; neither part may be "." or ".." (path traversal in the raw URL).
const REPO_RE = /^(?!\.{1,2}\/)[A-Za-z0-9_.-]{1,100}\/(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}$/;
const CONFIG_PATH = ".github/peer-review.json";
const MAX_INSTALLATIONS = 20;
const ANON_PASS_MAX_TTL = 28800;
const DEFAULT_ANON_ISSUER = "quarto-opr-signin";
const ANON_AUDIENCE = "quarto-opr-service";
const ANON_SCOPE = "opr:anonymous";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age": "86400",
};

const json = (body, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...CORS,
      ...extraHeaders,
    },
  });

const text = (msg, status) =>
  new Response(msg, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
  });

const isStr = (v, max = 2048) =>
  typeof v === "string" && v.length > 0 && v.length <= max;
const isRepoId = (v) => Number.isSafeInteger(v) && v > 0;

// ---- base64url -------------------------------------------------------------

const toB64u = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const fromB64u = (s) => {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad), (c) =>
    c.charCodeAt(0));
};

const toHex = (buf) =>
  Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

const pemToDer = (pem) => {
  const cleaned = String(pem).replace(/\\n/g, "\n").replace(/-----[^-]+-----|\s/g, "");
  return Uint8Array.from(atob(cleaned), (c) => c.charCodeAt(0));
};

// ---- anonymous pass (Ed25519 JWT with non-decryptable subject) -------------

const canIssueAnonPass = (env) =>
  isStr(env?.SIGNIN_ANON_KEY, 4096) && isStr(env?.ANON_ISSUER_PRIVATE_KEY, 8192);

async function issueAnonPass(env, { repo, repoId, userId, ttlSeconds = ANON_PASS_MAX_TTL }) {
  const subKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(env.SIGNIN_ANON_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sub = toHex(
    await crypto.subtle.sign(
      "HMAC",
      subKey,
      enc.encode(JSON.stringify(["quarto-opr:signin:v1", repoId, userId])),
    ),
  );
  const now = Math.floor(Date.now() / 1000);
  const ttl = Math.max(60, Math.min(ANON_PASS_MAX_TTL, Math.floor(Number(ttlSeconds) || ANON_PASS_MAX_TTL)));
  const header = toB64u(enc.encode(JSON.stringify({
    alg: "EdDSA",
    typ: "JWT",
    kid: env.ANON_ISSUER_KID || "v1",
  })));
  const payload = toB64u(enc.encode(JSON.stringify({
    iss: env.ANON_ISSUER || DEFAULT_ANON_ISSUER,
    aud: ANON_AUDIENCE,
    scope: ANON_SCOPE,
    sub,
    repo: repo.toLowerCase(),
    repoId,
    iat: now,
    exp: now + ttl,
  })));
  const privKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(env.ANON_ISSUER_PRIVATE_KEY),
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("Ed25519", privKey, enc.encode(`${header}.${payload}`));
  return {
    anon_pass: `${header}.${payload}.${toB64u(sig)}`,
    expires: (now + ttl) * 1000,
  };
}

// ---- ticket: HMAC binding a code to one repo -------------------------------

const enc = new TextEncoder();

const hmacKey = (env) =>
  crypto.subtle.importKey(
    "raw",
    enc.encode("peer-review-ticket:" + env.GITHUB_CLIENT_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );

const ticketMessage = (code, repo, repoId) =>
  enc.encode(`${code}\n${repo.toLowerCase()}\n${repoId}`);

async function signTicket(env, code, repo, repoId) {
  const sig = await crypto.subtle.sign(
    "HMAC", await hmacKey(env), ticketMessage(code, repo, repoId));
  return toB64u(sig);
}

async function verifyTicket(env, ticket, code, repo, repoId) {
  let sig;
  try {
    sig = fromB64u(ticket);
  } catch {
    return false;
  }
  return crypto.subtle.verify(
    "HMAC", await hmacKey(env), sig, ticketMessage(code, repo, repoId));
}

// ---- origins a repo has declared -------------------------------------------

const okScheme = (u) =>
  u.protocol === "https:" ||
  (u.protocol === "http:" && ["localhost", "127.0.0.1"].includes(u.hostname));

async function repoPolicy(repo) {
  try {
    const res = await fetch(
      `https://raw.githubusercontent.com/${repo}/HEAD/${CONFIG_PATH}`,
      { headers: { "User-Agent": UA }, cf: { cacheTtl: 300, cacheEverything: true } },
    );
    if (!res.ok) return { origins: [], anonymous: false };
    const cfg = await res.json();
    if (!cfg || typeof cfg !== "object" || !Array.isArray(cfg.origins)) {
      return { origins: [], anonymous: false };
    }
    const origins = [];
    for (const o of cfg.origins.slice(0, 20)) {
      try {
        const u = new URL(o);
        if (okScheme(u)) origins.push(u.origin);
      } catch { /* skip malformed entries */ }
    }
    return { origins, anonymous: cfg.anonymous !== false };
  } catch {
    return { origins: [], anonymous: false };
  }
}

async function declaredOrigins(repo) {
  return (await repoPolicy(repo)).origins;
}

// ---- GitHub calls ----------------------------------------------------------

const gh = (path, token) =>
  fetch(API + path, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": UA,
    },
  });

// True only if the token cannot reach any repository other than the expected
// one. Collaborators see the target repo under GET /user/installations
// (total === 1 && matched === 1). Outside reviewers on a public repo have no
// explicit role on the installation, so GET /user/installations lists 0 repos
// for them; in that case confirm via GET /repos/<repo> that the target is a
// public repository matching repo and repoId. Fails closed on any error or
// unexpected repository.
async function tokenScopedTo(token, repo, repoId) {
  try {
    const res = await gh("/user/installations?per_page=100", token);
    if (!res.ok) return false;
    const { installations = [] } = await res.json();
    if (installations.length > MAX_INSTALLATIONS) {
      return false;
    }
    const pages = await Promise.all(
      installations.map(async (inst) => {
        const r = await gh(
          `/user/installations/${inst.id}/repositories?per_page=2`, token);
        return r.ok ? r.json() : null;
      }),
    );
    let total = 0;
    let matched = 0;
    for (const p of pages) {
      if (!p || !Number.isInteger(p.total_count)) return false;
      total += p.total_count;
      for (const r of p.repositories || []) {
        if (r.id === repoId && String(r.full_name).toLowerCase() === repo.toLowerCase()) {
          matched += 1;
        }
      }
    }
    if (total === 1 && matched === 1) return true;
    if (total === 0) {
      const repoRes = await gh(`/repos/${repo}`, token);
      if (!repoRes.ok) return false;
      const r = await repoRes.json();
      return (
        r.private === false &&
        r.id === repoId &&
        String(r.full_name).toLowerCase() === repo.toLowerCase()
      );
    }
    return false;
  } catch {
    return false;
  }
}

async function revoke(env, token) {
  try {
    await fetch(`${API}/applications/${env.GITHUB_CLIENT_ID}/token`, {
      method: "DELETE",
      headers: {
        Authorization:
          "Basic " + btoa(`${env.GITHUB_CLIENT_ID}:${env.GITHUB_CLIENT_SECRET}`),
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": UA,
      },
      body: JSON.stringify({ access_token: token }),
    });
  } catch { /* best effort */ }
}

// ---- GET /login & GET /callback --------------------------------------------

const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;

async function parseAndValidateState(url) {
  const stateRaw = url.searchParams.get("state");
  if (!isStr(stateRaw, 4096)) return { error: text("Missing state.", 400) };

  let state;
  try {
    state = JSON.parse(new TextDecoder().decode(fromB64u(stateRaw)));
  } catch {
    return { error: text("Malformed state.", 400) };
  }

  const { repo, repo_id: repoId, return_to: returnTo } = state || {};
  if (!isStr(repo, 201) || !REPO_RE.test(repo) || !isRepoId(repoId) || !isStr(returnTo)) {
    return { error: text("Invalid state.", 400) };
  }

  let dest;
  try {
    dest = new URL(returnTo);
  } catch {
    return { error: text("Invalid return URL.", 400) };
  }
  if (!okScheme(dest) || dest.username || dest.password) {
    return { error: text("Invalid return URL.", 400) };
  }

  const origins = await declaredOrigins(repo);
  if (!origins.includes(dest.origin)) {
    return {
      error: text(
        `${dest.origin} is not listed in ${CONFIG_PATH} of ${repo}. Sign-in refused.`,
        403,
      ),
    };
  }

  return { stateRaw, repo, repoId, dest };
}

async function handleLogin(url, env) {
  const parsed = await parseAndValidateState(url);
  if (parsed.error) return parsed.error;

  const challenge = url.searchParams.get("code_challenge");
  const method = url.searchParams.get("code_challenge_method") || "S256";
  if (!isStr(challenge, 128) || !PKCE_CHALLENGE_RE.test(challenge) || method !== "S256") {
    return text("Invalid PKCE code_challenge.", 400);
  }

  const auth = new URL("https://github.com/login/oauth/authorize");
  auth.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  auth.searchParams.set("redirect_uri", `${url.origin}/callback`);
  auth.searchParams.set("state", parsed.stateRaw);
  auth.searchParams.set("code_challenge", challenge);
  auth.searchParams.set("code_challenge_method", "S256");
  auth.searchParams.set("allow_signup", "true");

  return new Response(null, {
    status: 302,
    headers: {
      Location: auth.toString(),
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    },
  });
}

async function handleCallback(url, env) {
  const parsed = await parseAndValidateState(url);
  if (parsed.error) return parsed.error;
  const { stateRaw, repo, repoId, dest } = parsed;

  const code = url.searchParams.get("code");
  const error = url.searchParams.get("error");
  if (isStr(code, 256)) {
    dest.searchParams.set("pr_code", code);
    dest.searchParams.set("pr_state", stateRaw);
    dest.searchParams.set("pr_ticket", await signTicket(env, code, repo, repoId));
  } else {
    dest.searchParams.set("pr_error", isStr(error, 100) ? error : "no_code");
    dest.searchParams.set("pr_state", stateRaw);
  }

  return new Response(null, {
    status: 302,
    headers: {
      Location: dest.toString(),
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    },
  });
}

async function fetchGithubUserId(token) {
  const res = await gh("/user", token);
  if (res.status === 401 || res.status === 403) return { status: 401 };
  if (!res.ok) return { status: 502 };
  const u = await res.json().catch(() => ({}));
  if (!Number.isSafeInteger(u?.id) || u.id <= 0 || u.type !== "User") {
    return { status: 401 };
  }
  return { status: 200, userId: u.id };
}

// ---- POST /token -----------------------------------------------------------

async function handleToken(request, url, env) {
  let input;
  try {
    input = await request.json();
  } catch {
    return json({ error: "invalid_json" }, 400);
  }

  const { code, code_verifier: verifier, repo, repo_id: repoId, ticket } = input || {};
  if (
    !isStr(code, 256) || !isStr(verifier, 256) || !isStr(ticket, 128) ||
    !isStr(repo, 201) || !REPO_RE.test(repo) || !isRepoId(repoId)
  ) {
    return json({ error: "invalid_request" }, 400);
  }

  if (!(await verifyTicket(env, ticket, code, repo, repoId))) {
    return json({ error: "invalid_ticket" }, 403);
  }

  // Defence in depth; the ticket is the real control.
  const origin = request.headers.get("Origin");
  const policy = await repoPolicy(repo);
  if (!origin || !policy.origins.includes(origin)) {
    return json({ error: "origin_not_declared" }, 403);
  }

  let data;
  try {
    const res = await fetch(GITHUB_TOKEN_URL, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "User-Agent": UA,
      },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        code_verifier: verifier,
        redirect_uri: `${url.origin}/callback`,
        repository_id: repoId,
      }),
    });
    data = await res.json();
  } catch {
    return json({ error: "bad_gateway" }, 502);
  }

  if (!data || data.error || !isStr(data.access_token, 512)) {
    return json(
      {
        error: (data && data.error) || "exchange_failed",
        error_description: data && data.error_description,
      },
      400,
    );
  }

  if (!(await tokenScopedTo(data.access_token, repo, repoId))) {
    await revoke(env, data.access_token);
    return json({ error: "scope_check_failed" }, 403);
  }

  // The refresh token is intentionally not returned.
  const out = {
    access_token: data.access_token,
    token_type: data.token_type || "bearer",
    expires_in: data.expires_in,
    repo,
    repo_id: repoId,
  };

  // When anonymous pass signing is configured and allowed by the repo, attach a
  // short-lived Ed25519-signed `anon_pass` so the browser never sends the GitHub
  // token to the review `service:` worker.
  if (canIssueAnonPass(env) && policy.anonymous) {
    try {
      const user = await fetchGithubUserId(data.access_token);
      if (user.status === 200) {
        const issued = await issueAnonPass(env, {
          repo,
          repoId,
          userId: user.userId,
          ttlSeconds: data.expires_in,
        });
        out.anon_pass = issued.anon_pass;
        out.anon_pass_expires = issued.expires;
      }
    } catch { /* non-fatal; browser can still request POST /anon/pass on demand */ }
  }

  return json(out, 200, { "Cache-Control": "private, no-store" });
}

// ---- POST /anon/pass -------------------------------------------------------

async function handleAnonPass(request, env) {
  if (!canIssueAnonPass(env)) {
    return json({ error: "anonymous_disabled" }, 503);
  }

  let input;
  try {
    input = await request.json();
  } catch {
    return json({ error: "invalid_json" }, 400);
  }

  const repo = input?.repo;
  const repoId = input?.repoId ?? input?.repo_id;
  if (!isStr(repo, 201) || !REPO_RE.test(repo) || !isRepoId(repoId)) {
    return json({ error: "invalid_request" }, 400);
  }

  const origin = request.headers.get("Origin");
  const policy = await repoPolicy(repo);
  if (!origin || !policy.origins.includes(origin)) {
    return json({ error: "origin_not_declared" }, 403);
  }
  if (!policy.anonymous) {
    return json({ error: "anonymous_not_allowed" }, 403);
  }

  const auth = request.headers.get("Authorization") || "";
  const m = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  const token = m ? m[1] : "";
  if (!isStr(token, 512)) {
    return json({ error: "unauthorized" }, 401);
  }

  if (!(await tokenScopedTo(token, repo, repoId))) {
    return json({ error: "scope_check_failed" }, 403);
  }

  let user;
  try {
    user = await fetchGithubUserId(token);
  } catch {
    return json({ error: "bad_gateway" }, 502);
  }
  if (user.status === 401) return json({ error: "unauthorized" }, 401);
  if (user.status !== 200) return json({ error: "bad_gateway" }, 502);

  try {
    const issued = await issueAnonPass(env, { repo, repoId, userId: user.userId });
    return json(issued, 200, { "Cache-Control": "private, no-store" });
  } catch {
    return json({ error: "issuer_error" }, 500);
  }
}

// ---- router ----------------------------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/login" && request.method === "GET") {
      return handleLogin(url, env);
    }
    if (url.pathname === "/callback" && request.method === "GET") {
      return handleCallback(url, env);
    }
    if (url.pathname === "/token") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS });
      }
      if (request.method === "POST") return handleToken(request, url, env);
      return json({ error: "method_not_allowed" }, 405);
    }
    if (url.pathname === "/anon/pass") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS });
      }
      if (request.method === "POST") return handleAnonPass(request, env);
      return json({ error: "method_not_allowed" }, 405);
    }
    return json({ error: "not_found" }, 404);
  },
};
