import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createWorker,
  asanaApi,
  buildTaskTitle,
  buildTaskNotes,
  verifyHmacSignature,
  STATE_COOKIE,
  ASANA_AUTHORIZE_URL,
  ASANA_TOKEN_URL,
  ASANA_API_BASE,
} from '../src/index.js';
import { scanPublicCopy } from '../scripts/wording-scan.mjs';

const CLIENT_ID = 'asana-client-id-value';
const CLIENT_SECRET = 'asana-client-secret-value';
const SYNC_SECRET = 'rewuu-sync-secret-value';
const REDIRECT_URI = 'https://rewuu-asana-app.example.workers.dev/oauth/callback';

function makeKv() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
  };
}

function envFor(overrides = {}) {
  return {
    ASANA_CLIENT_ID: CLIENT_ID,
    ASANA_CLIENT_SECRET: CLIENT_SECRET,
    REWUU_SYNC_SECRET: SYNC_SECRET,
    REDIRECT_URI,
    ASANA_KV: makeKv(),
    ...overrides,
  };
}

function get(path, headers = {}) {
  return new Request(`https://rewuu-asana-app.example.workers.dev${path}`, { method: 'GET', headers });
}

function post(path, body, headers = {}) {
  return new Request(`https://rewuu-asana-app.example.workers.dev${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));
  return Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
}

function sampleConversation() {
  return {
    id: 'conv_123',
    form_name: 'Customer feedback',
    completed_at: '2026-12-20T10:00:00.000Z',
    answers: [
      { question: 'What were you trying to do today?', answer: 'Set up a feedback form for my store.' },
      { question: 'Anything else we should know?', answer: 'It was quick.' },
    ],
  };
}

test('GET /health returns ok JSON', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/health'), envFor());
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, service: 'rewuu-asana-app' });
});

test('GET / install page links to Rewuu, privacy, terms and oauth start', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/'), envFor());
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /Rewuu Feedback Forms/);
  assert.match(body, /https:\/\/rewuu\.com/);
  assert.match(body, /https:\/\/rewuu\.com\/privacy/);
  assert.match(body, /https:\/\/rewuu\.com\/terms/);
  assert.match(body, /href="\/oauth\/start"/);
  assert.match(body, /Connect to Asana/);
});

test('GET /oauth/start redirects to Asana authorize with state cookie', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor());
  assert.equal(response.status, 302);
  const location = new URL(response.headers.get('location'));
  assert.equal(`${location.origin}${location.pathname}`, ASANA_AUTHORIZE_URL);
  assert.equal(location.searchParams.get('client_id'), CLIENT_ID);
  assert.equal(location.searchParams.get('response_type'), 'code');
  assert.equal(location.searchParams.get('redirect_uri'), REDIRECT_URI);
  const state = location.searchParams.get('state');
  assert.ok(state && state.length >= 32);
  const cookie = response.headers.get('set-cookie');
  assert.match(cookie, new RegExp(`^${STATE_COOKIE}=${state};`));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
});

test('GET /oauth/start without client id returns 503', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor({ ASANA_CLIENT_ID: '' }));
  assert.equal(response.status, 503);
});

test('GET /oauth/callback rejects mismatched state', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url) => {
      calls.push(url);
      return jsonResponse({});
    },
  });
  const request = get('/oauth/callback?code=abc&state=query-state', {
    cookie: `${STATE_COOKIE}=cookie-state`,
  });
  const response = await worker.fetch(request, envFor());
  assert.equal(response.status, 400);
  assert.equal(calls.length, 0);
});

test('GET /oauth/callback exchanges code, reads workspaces/projects, stores connection, shows confirmation', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      if (url === ASANA_TOKEN_URL) {
        return jsonResponse({
          access_token: 'asana-access-token',
          refresh_token: 'asana-refresh-token',
          token_type: 'bearer',
          expires_in: 3600,
          data: { gid: 'user-1', name: 'Rewuu Tester', email: 'ali@rewuu.com' },
        });
      }
      if (url === `${ASANA_API_BASE}/users/me?opt_fields=name,email,workspaces,workspaces.name`) {
        return jsonResponse({
          data: {
            gid: 'user-1',
            name: 'Rewuu Tester',
            email: 'ali@rewuu.com',
            workspaces: [{ gid: 'ws-1', name: 'Rewuu' }],
          },
        });
      }
      if (url === `${ASANA_API_BASE}/workspaces?opt_fields=name`) {
        return jsonResponse({ data: [{ gid: 'ws-1', name: 'Rewuu' }] });
      }
      if (url === `${ASANA_API_BASE}/workspaces/ws-1/projects?opt_fields=name`) {
        return jsonResponse({
          data: [
            { gid: 'proj-1', name: 'Customer feedback' },
            { gid: 'proj-2', name: 'Support' },
          ],
        });
      }
      return jsonResponse({}, 404);
    },
  });
  const env = envFor();
  const request = get('/oauth/callback?code=asana-code&state=state-1', {
    cookie: `${STATE_COOKIE}=state-1`,
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /connected to Asana/i);
  assert.match(body, /Rewuu Tester/);
  assert.match(body, /Rewuu/);
  assert.match(body, /Support/);

  const tokenCall = calls.find((call) => call.url === ASANA_TOKEN_URL);
  assert.ok(tokenCall, 'token endpoint called');
  assert.equal(tokenCall.init.method, 'POST');
  assert.equal(tokenCall.init.headers['content-type'], 'application/x-www-form-urlencoded');
  const params = new URLSearchParams(tokenCall.init.body);
  assert.equal(params.get('grant_type'), 'authorization_code');
  assert.equal(params.get('code'), 'asana-code');
  assert.equal(params.get('client_id'), CLIENT_ID);
  assert.equal(params.get('client_secret'), CLIENT_SECRET);
  assert.equal(params.get('redirect_uri'), REDIRECT_URI);

  const meCall = calls.find((call) => call.url.startsWith(`${ASANA_API_BASE}/users/me`));
  assert.ok(meCall, 'users/me called');
  assert.equal(meCall.init.headers.authorization, 'Bearer asana-access-token');
  assert.ok(calls.some((call) => call.url.includes('/workspaces/ws-1/projects')));

  const stored = JSON.parse(env.ASANA_KV.store.get('connection:user-1'));
  assert.equal(stored.access_token, 'asana-access-token');
  assert.equal(stored.refresh_token, 'asana-refresh-token');
  assert.equal(stored.workspace_id, 'ws-1');
  assert.equal(stored.project_id, 'proj-1');
  assert.equal(stored.workspaces.length, 1);
  assert.equal(stored.projects.length, 2);
  const storedDefault = JSON.parse(env.ASANA_KV.store.get('connection:default'));
  assert.equal(storedDefault.user_id, 'user-1');
});

test('GET /oauth/callback returns 502 when Asana declines the token', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({ error: 'invalid_grant' }, 400),
  });
  const request = get('/oauth/callback?code=asana-code&state=s', { cookie: `${STATE_COOKIE}=s` });
  const response = await worker.fetch(request, envFor());
  assert.equal(response.status, 502);
});

test('asanaApi posts JSON with Bearer auth', async () => {
  const calls = [];
  const result = await asanaApi({
    path: '/tasks',
    method: 'POST',
    accessToken: 'tok',
    body: { name: 'Task' },
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({ data: { gid: 'task-1' } });
    },
  });
  assert.equal(calls[0].url, `${ASANA_API_BASE}/tasks`);
  assert.equal(calls[0].init.headers.authorization, 'Bearer tok');
  assert.deepEqual(JSON.parse(calls[0].init.body), { data: { name: 'Task' } });
  assert.equal(result.data.data.gid, 'task-1');
});

test('buildTaskTitle uses the form name and stays bounded', () => {
  assert.equal(buildTaskTitle({ conversation: sampleConversation() }), 'Feedback: Customer feedback');
  const long = buildTaskTitle({ conversation: { form_name: 'x'.repeat(500) } });
  assert.ok(long.length <= 140);
});

test('buildTaskNotes formats questions and answers', () => {
  const text = buildTaskNotes({ conversation: sampleConversation() });
  assert.match(text, /^Customer feedback/);
  assert.match(text, /Conversation: conv_123/);
  assert.match(text, /What were you trying to do today\?/);
  assert.match(text, /Set up a feedback form for my store\./);
  assert.doesNotMatch(text, /\(no answer\)/);
});

test('buildTaskNotes handles empty answers', () => {
  const text = buildTaskNotes({ conversation: { id: 'c1', answers: [] } });
  assert.match(text, /No answers were recorded\./);
});

test('buildTaskNotes caps large answers', () => {
  const text = buildTaskNotes({
    conversation: {
      id: 'c2',
      answers: [{ question: 'Q', answer: 'a'.repeat(5000) }],
    },
  });
  assert.ok(text.length < 5000);
});

test('POST /webhooks/rewuu fails closed when secret is unset', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }),
    envFor({ REWUU_SYNC_SECRET: '' }),
  );
  assert.equal(response.status, 503);
});

test('POST /webhooks/rewuu rejects wrong bearer', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: 'Bearer nope' }),
    envFor(),
  );
  assert.equal(response.status, 401);
});

test('POST /webhooks/rewuu becomes 404 when Asana is not connected', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    envFor(),
  );
  assert.equal(response.status, 404);
});

test('POST /webhooks/rewuu returns 409 when no project is available', async () => {
  const worker = createWorker();
  const env = envFor();
  await env.ASANA_KV.put(
    'connection:default',
    JSON.stringify({ access_token: 'asana-access-token', workspaces: [], projects: [], project_id: '' }),
  );
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 409);
});

test('POST /webhooks/rewuu creates an Asana task with Bearer auth', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      return jsonResponse({
        data: { gid: 'task-1', name: 'Feedback: Customer feedback', permalink_url: 'https://app.asana.com/0/proj-1/task-1' },
      });
    },
  });
  const env = envFor();
  await env.ASANA_KV.put(
    'connection:default',
    JSON.stringify({
      access_token: 'asana-access-token',
      workspace_id: 'ws-1',
      projects: [{ gid: 'proj-1', name: 'Customer feedback', workspace_gid: 'ws-1' }],
      project_id: 'proj-1',
    }),
  );

  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 201);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.task.gid, 'task-1');
  assert.equal(data.project_gid, 'proj-1');

  const call = calls.find((entry) => entry.url === `${ASANA_API_BASE}/tasks`);
  assert.ok(call, 'tasks endpoint called');
  assert.equal(call.init.headers.authorization, 'Bearer asana-access-token');
  const payload = JSON.parse(call.init.body);
  assert.equal(payload.data.name, 'Feedback: Customer feedback');
  assert.deepEqual(payload.data.projects, ['proj-1']);
  assert.match(payload.data.notes, /What were you trying to do today\?/);
});

test('POST /webhooks/rewuu accepts a valid HMAC signature', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({ data: { gid: 'task-2', name: 'Feedback' } }),
  });
  const env = envFor();
  await env.ASANA_KV.put(
    'connection:default',
    JSON.stringify({
      access_token: 'asana-access-token',
      projects: [{ gid: 'proj-2', name: 'Support', workspace_gid: 'ws-1' }],
      project_id: 'proj-2',
    }),
  );
  const payload = JSON.stringify({ conversation: sampleConversation() });
  const signature = await hmacHex(SYNC_SECRET, payload);
  const response = await worker.fetch(
    post('/webhooks/rewuu', payload, { 'x-rewuu-signature': `sha256=${signature}` }),
    env,
  );
  assert.equal(response.status, 201);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.project_gid, 'proj-2');
});

test('POST /webhooks/rewuu refreshes an expired access token', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      if (url === ASANA_TOKEN_URL) {
        return jsonResponse({ access_token: 'fresh-token', refresh_token: 'fresh-refresh', expires_in: 3600 });
      }
      return jsonResponse({ data: { gid: 'task-3', name: 'Feedback' } });
    },
  });
  const env = envFor();
  await env.ASANA_KV.put(
    'connection:default',
    JSON.stringify({
      access_token: 'expired-token',
      refresh_token: 'old-refresh',
      expires_at: '2020-01-01T00:00:00.000Z',
      projects: [{ gid: 'proj-1', workspace_gid: 'ws-1' }],
      project_id: 'proj-1',
    }),
  );
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 201);
  assert.ok(calls.some((call) => call.url === ASANA_TOKEN_URL));
  const taskCall = calls.find((call) => call.url === `${ASANA_API_BASE}/tasks`);
  assert.equal(taskCall.init.headers.authorization, 'Bearer fresh-token');
  const stored = JSON.parse(env.ASANA_KV.store.get('connection:default'));
  assert.equal(stored.access_token, 'fresh-token');
});

test('verifyHmacSignature rejects malformed signatures', async () => {
  assert.equal(await verifyHmacSignature(SYNC_SECRET, 'x', 'sha256=zz'), false);
  assert.equal(await verifyHmacSignature('', 'x', 'sha256=zz'), false);
});

test('unknown routes return 404 JSON', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/nope'), envFor());
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { ok: false, error: 'Not found' });
});

test('public copy has no banned phrases', async () => {
  const findings = await scanPublicCopy(new URL('..', import.meta.url).pathname);
  assert.deepEqual(findings, []);
});
