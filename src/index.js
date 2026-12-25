/**
 * Rewuu Feedback Forms — Asana integration (Cloudflare Worker, zero dependencies).
 *
 * Public OAuth 2.0 integration for Asana:
 *   GET  /health            Health check.
 *   GET  /                  Install page (dedicated install/landing page for Asana).
 *   GET  /oauth/start       Sets a CSRF state cookie and redirects to Asana's authorize URL.
 *   GET  /oauth/callback    Verifies state, exchanges the code for an access token, reads
 *                           the user's workspaces and projects, stores the connection and
 *                           shows a confirmation page.
 *   POST /webhooks/rewuu    Authenticated (Bearer or HMAC-SHA256) sync endpoint that turns a
 *                           completed Rewuu feedback conversation into an Asana task.
 *
 * Secrets (set with `wrangler secret put`, never committed):
 *   ASANA_CLIENT_ID, ASANA_CLIENT_SECRET, REWUU_SYNC_SECRET
 */

export const SERVICE_NAME = 'rewuu-asana-app';
export const APP_NAME = 'Rewuu Feedback Forms';
export const CATEGORY = 'AI customer feedback software';

export const REWUU_SITE_URL = 'https://rewuu.com';
export const REWUU_PRIVACY_URL = 'https://rewuu.com/privacy';
export const REWUU_TERMS_URL = 'https://rewuu.com/terms';
export const GITHUB_REPO_URL = 'https://github.com/madashti23/rewuu-asana-app';

export const ASANA_AUTHORIZE_URL = 'https://app.asana.com/-/oauth_authorize';
export const ASANA_TOKEN_URL = 'https://app.asana.com/-/oauth_token';
export const ASANA_API_BASE = 'https://app.asana.com/api/1.0';
export const ASANA_SCOPE = 'default';

export const STATE_COOKIE = 'rewuu_asana_state';
export const STATE_TTL_SECONDS = 600;

const MAX_ANSWERS = 500;
const MAX_FIELD_LENGTH = 4000;
const MAX_NOTES_LENGTH = 20000;
const MAX_TITLE_LENGTH = 140;

const PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// Fallback connection store used only when no KV binding is configured.
const memoryStore = new Map();

function getStore(env) {
  if (env.ASANA_KV && typeof env.ASANA_KV.get === 'function') return env.ASANA_KV;
  return {
    async get(key) {
      return memoryStore.has(key) ? memoryStore.get(key) : null;
    },
    async put(key, value) {
      memoryStore.set(key, value);
    },
  };
}

function json(data, { status = 200 } = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function html(markup, status = 200, extraHeaders = {}) {
  return new Response(markup, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': PAGE_CSP,
      ...extraHeaders,
    },
  });
}

function redirect(location, extraHeaders = {}) {
  return new Response(null, {
    status: 302,
    headers: { location, 'cache-control': 'no-store', ...extraHeaders },
  });
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function randomHex(bytes = 24) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  const x = String(a ?? '');
  const y = String(b ?? '');
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

function textEncoder() {
  return new TextEncoder();
}

/** Verify an HMAC-SHA256 hex signature (optionally prefixed with "sha256="). */
export async function verifyHmacSignature(secret, bodyText, signatureHeader) {
  if (!secret || !signatureHeader) return false;
  const provided = String(signatureHeader).trim().replace(/^sha256=/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(provided)) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, textEncoder().encode(bodyText)));
  const expected = Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
  return safeEqual(provided, expected);
}

function parseCookies(request) {
  const out = {};
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) out[name] = decodeURIComponent(value);
  }
  return out;
}

function stateCookie(value) {
  return `${STATE_COOKIE}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=${STATE_TTL_SECONDS}`;
}

function clearStateCookie() {
  return `${STATE_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=0`;
}

function redirectUriFor(request, env) {
  return env.REDIRECT_URI || `${new URL(request.url).origin}/oauth/callback`;
}

const PAGE_STYLE = `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         background: #f6f7fb; color: #16181d; line-height: 1.55; }
  main { max-width: 700px; margin: 0 auto; padding: 48px 20px 64px; }
  .card { background: #fff; border: 1px solid #e4e6eb; border-radius: 18px; padding: 32px; box-shadow: 0 12px 32px rgba(20, 24, 40, 0.06); }
  h1 { margin: 0 0 12px; font-size: 28px; line-height: 1.2; letter-spacing: -0.02em; }
  h2 { margin: 22px 0 8px; font-size: 17px; }
  p { margin: 0 0 14px; color: #3a3f4b; }
  ol, ul { margin: 0 0 18px; padding-left: 20px; color: #3a3f4b; }
  li { margin-bottom: 6px; }
  .btn { display: inline-block; margin: 10px 8px 6px 0; padding: 12px 20px; border-radius: 12px; border: 1px solid #d0d5dd;
         background: #fff; color: #16181d; font-weight: 600; font-size: 15px; cursor: pointer; text-decoration: none; }
  .btn.primary { background: #16181d; border-color: #16181d; color: #fff; }
  .muted { color: #6b7280; font-size: 14px; }
  .brand { display: inline-flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 700; font-size: 15px; color: #16181d; }
  .brand-badge { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: 9px; background: #16181d; color: #fff; font-weight: 800; font-size: 16px; }
  a { color: #3730a3; }
  footer { margin-top: 24px; color: #6b7280; font-size: 14px; }
`;

function footer() {
  return `<footer>Rewuu Feedback Forms — ${CATEGORY} · <a href="${REWUU_SITE_URL}">rewuu.com</a> · <a href="${REWUU_PRIVACY_URL}">Privacy</a> · <a href="${REWUU_TERMS_URL}">Terms</a></footer>`;
}

function landingPage() {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rewuu Feedback Forms for Asana</title>
<meta name="description" content="AI customer feedback software for Asana.">
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms for Asana</h1>
    <p>AI customer feedback software for Asana. Connect your Asana workspace with OAuth 2.0 to turn completed customer feedback conversations into Asana tasks. Each task keeps the questions and the customer's answers in their own words.</p>
    <h2>How to install</h2>
    <ol>
      <li>Click <strong>Connect to Asana</strong> and approve the OAuth 2.0 connection for your workspace.</li>
      <li>Choose the Asana project that should receive feedback tasks.</li>
      <li>When a Rewuu feedback conversation is completed, Rewuu creates an Asana task with the full conversation in the notes.</li>
    </ol>
    <a class="btn primary" href="/oauth/start">Connect to Asana</a>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
    <p class="muted" style="margin-top:16px">You can disconnect Rewuu Feedback Forms from your Asana account settings at any time.</p>
  </div>
  ${footer()}
</main>
</body>
</html>`);
}

function messagePage({ title, heading, message, status = 200 }) {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(message)}</p>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
  </div>
  ${footer()}
</main>
</body>
</html>`, status);
}

function connectedPage({ userName, userEmail, workspaces, projects, projectId }) {
  const who = userName ? `<strong>${escapeHtml(userName)}</strong>` : 'your Asana account';
  const workspaceRows = workspaces.length
    ? `<ul>${workspaces.map((workspace) => `<li>${escapeHtml(workspace.name)}</li>`).join('')}</ul>`
    : '<p class="muted">No workspaces are visible for this account yet. Create a workspace in Asana, then reconnect.</p>';
  const projectRows = projects.length
    ? `<ul>${projects.map((project) => `<li>${escapeHtml(project.name)}</li>`).join('')}</ul>`
    : '<p class="muted">No projects are visible yet. Create a project in Asana, then reconnect.</p>';
  const chosen = projects.find((project) => project.gid === projectId);
  const defaultProject = chosen
    ? `<p class="muted">Default project for new tasks: <strong>${escapeHtml(chosen.name)}</strong>.</p>`
    : '<p class="muted">No default project is set yet. Pass a project GID with each feedback conversation, or create a project in Asana and reconnect.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connected — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms is connected to Asana</h1>
    <p>Connected to ${who}${userEmail ? ` (${escapeHtml(userEmail)})` : ''}. Completed feedback conversations from Rewuu become Asana tasks with the questions and the customer's answers in their own words.</p>
    <h2>Workspaces visible to this connection</h2>
    ${workspaceRows}
    <h2>Projects visible to this connection</h2>
    ${projectRows}
    ${defaultProject}
    <h2>How your feedback is saved</h2>
    <ol>
      <li>When a Rewuu feedback conversation is completed, the questions and the customer's answers are formatted into a single task description.</li>
      <li>Rewuu creates an Asana task in the chosen project titled after the form.</li>
      <li>The task keeps the full conversation text so your team can assign and follow up in Asana.</li>
    </ol>
    <p class="muted">You can disconnect Rewuu Feedback Forms from your Asana account settings at any time.</p>
  </div>
  ${footer()}
</main>
</body>
</html>`;
}

function handleHealth() {
  return json({ ok: true, service: SERVICE_NAME });
}

function handleOauthStart(request, env) {
  const clientId = env.ASANA_CLIENT_ID;
  if (!clientId) {
    return messagePage({
      title: 'Not configured',
      heading: 'Asana connection is not configured yet',
      message: 'The ASANA_CLIENT_ID setting is missing. Please try again later.',
      status: 503,
    });
  }
  const state = randomHex(24);
  const redirectUri = redirectUriFor(request, env);
  const authorize = new URL(ASANA_AUTHORIZE_URL);
  authorize.searchParams.set('response_type', 'code');
  authorize.searchParams.set('client_id', clientId);
  authorize.searchParams.set('redirect_uri', redirectUri);
  authorize.searchParams.set('state', state);
  return redirect(authorize.toString(), { 'set-cookie': stateCookie(state) });
}

/** Call the Asana REST API with a Bearer token. */
export async function asanaApi({ path, method = 'GET', accessToken, body, fetchImpl = fetch }) {
  const init = {
    method,
    headers: {
      authorization: `Bearer ${accessToken}`,
      accept: 'application/json',
    },
  };
  if (body !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify({ data: body });
  }
  const response = await fetchImpl(`${ASANA_API_BASE}${path}`, init);
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  return { response, data };
}

async function loadWorkspacesAndProjects(accessToken, fetchImpl) {
  let userName = '';
  let userEmail = '';
  let workspaces = [];
  let projects = [];

  try {
    const me = await asanaApi({
      path: '/users/me?opt_fields=name,email,workspaces,workspaces.name',
      accessToken,
      fetchImpl,
    });
    if (me.response.ok && me.data?.data) {
      userName = String(me.data.data.name ?? '');
      userEmail = String(me.data.data.email ?? '');
      if (Array.isArray(me.data.data.workspaces)) {
        workspaces = me.data.data.workspaces
          .map((workspace) => ({
            gid: String(workspace?.gid ?? ''),
            name: String(workspace?.name ?? ''),
          }))
          .filter((workspace) => workspace.gid);
      }
    }
  } catch {
    // The connection can still be stored without the display fields.
  }

  try {
    const list = await asanaApi({ path: '/workspaces?opt_fields=name', accessToken, fetchImpl });
    if (list.response.ok && Array.isArray(list.data?.data) && list.data.data.length) {
      const seen = new Set(workspaces.map((workspace) => workspace.gid));
      for (const workspace of list.data.data) {
        const gid = String(workspace?.gid ?? '');
        if (!gid || seen.has(gid)) continue;
        seen.add(gid);
        workspaces.push({ gid, name: String(workspace?.name ?? '') });
      }
    }
  } catch {
    // Ignore — workspaces from /users/me are enough.
  }

  for (const workspace of workspaces.slice(0, 5)) {
    try {
      const list = await asanaApi({
        path: `/workspaces/${encodeURIComponent(workspace.gid)}/projects?opt_fields=name`,
        accessToken,
        fetchImpl,
      });
      if (list.response.ok && Array.isArray(list.data?.data)) {
        for (const project of list.data.data) {
          const gid = String(project?.gid ?? '');
          if (!gid) continue;
          projects.push({
            gid,
            name: String(project?.name ?? ''),
            workspace_gid: workspace.gid,
          });
        }
      }
    } catch {
      // Ignore projects for workspaces that cannot be read.
    }
  }

  return { userName, userEmail, workspaces, projects };
}

async function handleOauthCallback(request, env, url, fetchImpl) {
  const cookieState = parseCookies(request)[STATE_COOKIE] || '';
  const queryState = url.searchParams.get('state') || '';
  const error = url.searchParams.get('error');

  if (error) {
    return messagePage({
      title: 'Not connected',
      heading: 'Asana authorization was not completed',
      message: `Asana returned: ${error}. You can close this page and start again from the Rewuu Feedback Forms page.`,
      status: 400,
    });
  }
  if (!cookieState || !queryState || !safeEqual(cookieState, queryState)) {
    return messagePage({
      title: 'Invalid state',
      heading: 'This connection link is no longer valid',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  const code = url.searchParams.get('code') || '';
  if (!code) {
    return messagePage({
      title: 'Missing code',
      heading: 'Asana did not return an authorization code',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  if (!env.ASANA_CLIENT_ID || !env.ASANA_CLIENT_SECRET) {
    return messagePage({
      title: 'Not configured',
      heading: 'Asana connection is not configured yet',
      message: 'The Asana client credentials are missing. Please try again later.',
      status: 503,
    });
  }

  const redirectUri = redirectUriFor(request, env);
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    client_id: env.ASANA_CLIENT_ID,
    client_secret: env.ASANA_CLIENT_SECRET,
    redirect_uri: redirectUri,
  });

  let tokenResponse;
  let tokenData;
  try {
    tokenResponse = await fetchImpl(ASANA_TOKEN_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: form.toString(),
    });
    tokenData = await tokenResponse.json();
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'Asana did not respond',
      message: 'The connection could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  if (!tokenResponse.ok || !tokenData?.access_token) {
    return messagePage({
      title: 'Connection failed',
      heading: 'Asana declined the connection',
      message: 'The authorization could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  const accessToken = String(tokenData.access_token);
  const { userName, userEmail, workspaces, projects } = await loadWorkspacesAndProjects(
    accessToken,
    fetchImpl,
  );

  const userId = String(tokenData?.data?.gid ?? tokenData?.data?.id ?? 'default') || 'default';
  const projectId = projects.length ? projects[0].gid : '';
  const workspaceId = workspaces.length ? workspaces[0].gid : '';
  const expiresIn = Number(tokenData.expires_in) || 3600;
  const record = {
    user_id: userId,
    user_name: userName,
    user_email: userEmail,
    workspaces,
    workspace_id: workspaceId,
    projects,
    project_id: projectId,
    access_token: accessToken,
    refresh_token: tokenData.refresh_token ? String(tokenData.refresh_token) : '',
    token_type: tokenData.token_type || 'bearer',
    expires_in: expiresIn,
    expires_at: new Date(Date.now() + expiresIn * 1000).toISOString(),
    scope: tokenData.scope || ASANA_SCOPE,
    connected_at: new Date().toISOString(),
  };
  try {
    const store = getStore(env);
    await store.put(`connection:${userId}`, JSON.stringify(record));
    await store.put('connection:default', JSON.stringify(record));
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'The connection could not be saved',
      message: 'Please try again in a moment.',
      status: 500,
    });
  }

  const response = html(
    connectedPage({ userName, userEmail, workspaces, projects, projectId }),
    200,
  );
  response.headers.set('set-cookie', clearStateCookie());
  return response;
}

/** Build the Asana task title for a completed conversation. */
export function buildTaskTitle({ conversation, fallbackId = '' }) {
  const formName = String(conversation?.form_name || '').trim() || 'Customer feedback';
  const raw = `Feedback: ${formName}`;
  if (raw.length <= MAX_TITLE_LENGTH) return raw;
  return `${raw.slice(0, MAX_TITLE_LENGTH - 1).trimEnd()}…`;
}

/** Build the task notes for a completed conversation. */
export function buildTaskNotes({ conversation, fallbackId = '' }) {
  const formName = String(conversation?.form_name || '').trim() || 'Customer feedback';
  const conversationId = String(conversation?.id || fallbackId || '').trim();
  const completedAt = String(conversation?.completed_at || conversation?.completedAt || '').trim();
  const completedIso = completedAt && !Number.isNaN(Date.parse(completedAt))
    ? new Date(completedAt).toISOString()
    : new Date().toISOString();
  const answers = Array.isArray(conversation?.answers) ? conversation.answers.slice(0, MAX_ANSWERS) : [];

  const lines = [
    'Customer feedback',
    '',
    `- Form: ${formName}`,
    `- Conversation: ${conversationId || 'unknown'}`,
    `- Completed: ${completedIso}`,
    '',
    'Questions and answers',
    '',
  ];

  if (answers.length === 0) {
    lines.push('No answers were recorded.', '');
  } else {
    answers.forEach((entry, index) => {
      const question = String(entry?.question ?? '').trim() || `Question ${index + 1}`;
      const answer = String(entry?.answer ?? '').trim() || '(no answer)';
      lines.push(`${question}`, '', answer.slice(0, MAX_FIELD_LENGTH), '');
    });
  }

  lines.push('---', '', 'Added by Rewuu Feedback Forms. https://rewuu.com', '');
  const text = lines.join('\n');
  return text.length > MAX_NOTES_LENGTH ? text.slice(0, MAX_NOTES_LENGTH) : text;
}

/** Auth check for the Rewuu sync webhook. Fail-closed when REWUU_SYNC_SECRET is unset. */
export async function authenticateWebhook(request, env, bodyText) {
  const secret = env.REWUU_SYNC_SECRET;
  if (!secret) return { ok: false, status: 503, error: 'Webhook is not configured' };

  const bearer = (request.headers.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (bearer && safeEqual(bearer[1].trim(), secret)) return { ok: true };

  const signature = request.headers.get('x-rewuu-signature');
  if (signature && (await verifyHmacSignature(secret, bodyText, signature))) return { ok: true };

  return { ok: false, status: 401, error: 'Unauthorized' };
}

/** Exchange a refresh token for a fresh Asana access token. */
async function refreshAccessToken(env, record, fetchImpl) {
  if (!record.refresh_token || !env.ASANA_CLIENT_ID || !env.ASANA_CLIENT_SECRET) return null;
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: record.refresh_token,
    client_id: env.ASANA_CLIENT_ID,
    client_secret: env.ASANA_CLIENT_SECRET,
  });
  try {
    const response = await fetchImpl(ASANA_TOKEN_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: form.toString(),
    });
    const data = await response.json();
    if (!response.ok || !data?.access_token) return null;
    const expiresIn = Number(data.expires_in) || 3600;
    return {
      ...record,
      access_token: String(data.access_token),
      refresh_token: data.refresh_token ? String(data.refresh_token) : record.refresh_token,
      token_type: data.token_type || 'bearer',
      expires_in: expiresIn,
      expires_at: new Date(Date.now() + expiresIn * 1000).toISOString(),
      refreshed_at: new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

async function handleWebhook(request, env, fetchImpl) {
  let bodyText;
  try {
    bodyText = await request.text();
  } catch {
    return json({ ok: false, error: 'Unreadable request body' }, { status: 400 });
  }

  const auth = await authenticateWebhook(request, env, bodyText);
  if (!auth.ok) return json({ ok: false, error: auth.error }, { status: auth.status });

  let body;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return json({ ok: false, error: 'Invalid JSON body' }, { status: 400 });
  }

  const conversation = body?.conversation;
  if (!conversation || typeof conversation !== 'object') {
    return json({ ok: false, error: 'conversation is required' }, { status: 400 });
  }
  if (!Array.isArray(conversation.answers)) {
    return json({ ok: false, error: 'conversation.answers must be an array' }, { status: 400 });
  }

  const connectionId = String(body?.connection_id || 'default').trim() || 'default';
  const store = getStore(env);
  let record = null;
  try {
    const raw = await store.get(`connection:${connectionId}`);
    record = raw ? JSON.parse(raw) : null;
  } catch {
    record = null;
  }
  if (!record?.access_token) {
    return json(
      { ok: false, error: 'Asana is not connected. Connect Rewuu Feedback Forms to Asana first.' },
      { status: 404 },
    );
  }

  const projectGid = String(body?.project_gid || body?.project_id || record.project_id || '').trim();
  if (!projectGid) {
    return json(
      { ok: false, error: 'Choose an Asana project that should receive feedback tasks.' },
      { status: 409 },
    );
  }
  const project = Array.isArray(record.projects)
    ? record.projects.find((entry) => entry.gid === projectGid)
    : null;
  const workspaceGid = String(body?.workspace_gid || project?.workspace_gid || record.workspace_id || '').trim();

  // Refresh the access token when it has expired and a refresh token is available.
  let accessToken = record.access_token;
  const expiresAtMs = Date.parse(record.expires_at || '');
  if (!Number.isNaN(expiresAtMs) && expiresAtMs <= Date.now() + 60_000) {
    const refreshed = await refreshAccessToken(env, record, fetchImpl);
    if (refreshed) {
      record = refreshed;
      accessToken = refreshed.access_token;
      try {
        await store.put(`connection:${connectionId}`, JSON.stringify(record));
        if (connectionId !== 'default') {
          await store.put(`connection:${record.user_id || 'default'}`, JSON.stringify(record));
        }
      } catch {
        // The fresh token still works for this request.
      }
    }
  }

  const fallbackId = `conv_${Date.now()}`;
  const title = buildTaskTitle({ conversation, fallbackId });
  const notes = buildTaskNotes({ conversation, fallbackId });

  const taskData = { name: title, notes, projects: [projectGid] };
  if (workspaceGid && !project) taskData.workspace = workspaceGid;

  let result;
  try {
    result = await asanaApi({
      path: '/tasks',
      method: 'POST',
      accessToken,
      body: taskData,
      fetchImpl,
    });
  } catch {
    return json({ ok: false, error: 'Asana did not respond' }, { status: 502 });
  }

  if (!result.response.ok || !result.data?.data?.gid) {
    return json(
      {
        ok: false,
        error: 'Asana rejected the task',
        asana_status: result.response.status,
      },
      { status: 502 },
    );
  }

  const task = result.data.data;
  return json(
    {
      ok: true,
      task: {
        gid: task.gid || null,
        name: task.name || title,
        url: task.permalink_url || null,
      },
      project_gid: projectGid,
    },
    { status: 201 },
  );
}

export function createWorker({ fetchImpl = fetch } = {}) {
  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, '') || '/';
      const method = request.method.toUpperCase();

      if (method === 'GET' && path === '/health') return handleHealth();
      if (method === 'GET' && path === '/') return landingPage();
      if (method === 'GET' && path === '/oauth/start') return handleOauthStart(request, env);
      if (method === 'GET' && path === '/oauth/callback') {
        return handleOauthCallback(request, env, url, fetchImpl);
      }
      if (method === 'POST' && path === '/webhooks/rewuu') return handleWebhook(request, env, fetchImpl);

      return json({ ok: false, error: 'Not found' }, { status: 404 });
    },
  };
}

export default createWorker();
