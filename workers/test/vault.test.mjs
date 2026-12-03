import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createBackend, multipartBody } from './helpers.mjs';

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** 私密区走独立 Host 分流；测试里把 VAULT_HOST 指向 127.0.0.1。 */
function vaultBackend(options = {}) {
  return createBackend({
    ...options,
    bindings: {
      VAULT_HOST: '127.0.0.1',
      VAULT_PASSWORD: 'correct-horse',
      VAULT_SECRET: 'test-secret',
      ...options.bindings,
    },
  });
}

async function post(app, path, fields, headers = {}) {
  const response = await app.request(
    'POST',
    path,
    new URLSearchParams(fields).toString(),
    { ...FORM, ...headers },
    { redirect: 'manual' }
  );
  return {
    status: response.status,
    headers: response.headers,
    text: typeof response.data === 'string' ? response.data : JSON.stringify(response.data),
  };
}

function sessionCookie(response) {
  const raw = response.headers.get('set-cookie') ?? '';
  const match = raw.match(/menav_vault=([^;]+)/);
  return match ? `menav_vault=${match[1]}` : '';
}

test('未配置密码时私密区整体拒绝访问', async (t) => {
  const app = await createBackend({ bindings: { VAULT_HOST: '127.0.0.1' } });
  t.after(() => app.dispose());
  const page = await app.request('GET', '/');
  assert.equal(page.status, 503);
  assert.match(page.data, /尚未配置/);
});

test('未登录只显示登录页，登录后按分类渲染条目', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());

  const anonymous = await app.request('GET', '/');
  assert.equal(anonymous.status, 200);
  assert.match(anonymous.data, /请输入访问密码/);
  assert.doesNotMatch(anonymous.data, /订阅地址/);
  assert.equal(anonymous.headers.get('cache-control'), 'no-store');
  assert.match(anonymous.headers.get('content-security-policy') ?? '', /default-src 'none'/);
  assert.match(anonymous.headers.get('content-security-policy') ?? '', /connect-src 'self'/);

  // GET /login 兜底重定向：登录页渲染在 POST 响应里，刷新 /login 不应 404。
  const loginRedirect = await app.request('GET', '/login', undefined, {}, { redirect: 'manual' });
  assert.equal(loginRedirect.status, 302);
  assert.equal(loginRedirect.headers.get('location'), '/');

  const login = await post(app, '/login', { password: 'correct-horse' });
  assert.equal(login.status, 200);
  assert.match(login.text, /退出/);
  const cookie = sessionCookie(login);
  assert.ok(cookie, '登录后应写入会话 Cookie');
  assert.match(login.headers.get('set-cookie') ?? '', /HttpOnly/);
  assert.match(login.headers.get('set-cookie') ?? '', /Secure/);
  assert.match(login.headers.get('set-cookie') ?? '', /SameSite=Lax/);

  const created = await post(
    app,
    '/items',
    {
      kind: 'link',
      category: '订阅',
      title: '主订阅地址',
      url: 'https://example.com/sub?token=abc',
      note: '机场订阅',
    },
    { cookie }
  );
  assert.equal(created.status, 303);

  const page = await app.request('GET', '/', undefined, { cookie });
  assert.equal(page.status, 200);
  assert.match(page.data, /订阅 · 1/);
  assert.match(page.data, /主订阅地址/);
  assert.match(page.data, /https:\/\/example\.com\/sub\?token=abc/);

  const api = await app.request('GET', '/api/items', undefined, { cookie });
  assert.equal(api.status, 200);
  assert.equal(api.data.items.length, 1);
  assert.equal(api.data.items[0].title, '主订阅地址');
  assert.equal((await app.request('GET', '/api/items')).status, 401);
});

test('密码错误返回 401，且不写入会话', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const response = await post(app, '/login', { password: 'wrong' });
  assert.equal(response.status, 401);
  assert.match(response.text, /密码不正确/);
  assert.equal(sessionCookie(response), '');
});

test('伪造或过期的会话 Cookie 一律拒绝', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const forged = [
    'menav_vault=9999999999.deadbeef',
    'menav_vault=1.9999999999',
    'menav_vault=garbage',
  ];
  for (const cookie of forged) {
    const page = await app.request('GET', '/', undefined, { cookie });
    assert.equal(page.status, 200);
    assert.match(page.data, /请输入访问密码/, cookie);
    assert.equal((await app.request('GET', '/api/items', undefined, { cookie })).status, 401);
  }
});

test('同一 IP 连续失败 10 次后进入限速窗口', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  for (let i = 0; i < 10; i++) {
    const response = await post(app, '/login', { password: 'wrong' });
    assert.equal(response.status, 401, `第 ${i + 1} 次`);
  }
  const blocked = await post(app, '/login', { password: 'correct-horse' });
  assert.equal(blocked.status, 429);
  assert.match(blocked.text, /尝试次数过多/);
  assert.equal(blocked.headers.get('retry-after'), '900');
});

test('未登录不能增删条目（登录接口接受任意来源）', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());

  // 登录接口不再做 Origin 同源校验：跨站表单也应正常处理
  // （CSRF 防护依赖 SameSite=Lax Cookie + 密码门槛 + IP 限速）。
  const crossSite = await post(
    app,
    '/login',
    { password: 'correct-horse' },
    { origin: 'https://evil.example' }
  );
  assert.equal(crossSite.status, 200);
  assert.ok(sessionCookie(crossSite));

  const anonymous = await post(app, '/items', { kind: 'link', title: 'x', url: 'https://x.test' });
  assert.equal(anonymous.status, 303);
  assert.equal((await app.request('GET', '/api/items')).status, 401);

  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);
  const badUrl = await post(
    app,
    '/items',
    { kind: 'link', title: '坏链接', url: 'javascript:alert(1)' },
    { cookie }
  );
  assert.equal(badUrl.status, 400);
  assert.match(badUrl.text, /http:\/\/ 或 https:\/\//);
});

test('私密条目不会进入公开快照', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);
  await post(
    app,
    '/items',
    { kind: 'link', category: '私密', title: '绝密订阅', url: 'https://secret.example/sub' },
    { cookie }
  );

  // 快照构建只读取 pages/categories/sites 与 snapshot_chunks；
  // 私密条目必须只存在于 vault_items，不能落到任何公开表。
  const db = await app.db();
  const siteLeak = await db
    .prepare(
      "SELECT COUNT(*) AS n FROM sites WHERE name LIKE '%绝密%' OR url LIKE '%secret.example%'"
    )
    .first();
  assert.equal(siteLeak.n, 0);
  const categoryLeak = await db
    .prepare("SELECT COUNT(*) AS n FROM categories WHERE label LIKE '%私密%'")
    .first();
  assert.equal(categoryLeak.n, 0);
  const stored = await db.prepare('SELECT COUNT(*) AS n FROM vault_items').first();
  assert.equal(stored.n, 1);
});

// ── 文件存储(R2)──────────────────────────────────────────────

/** 确定性字节序列,便于上传/下载逐字节比对。 */
function makePatterned(size) {
  const bytes = new Uint8Array(size);
  for (let i = 0; i < size; i += 1) bytes[i] = (i * 31 + 7) % 251;
  return bytes;
}

const sha256Hex = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

async function formUpload(app, cookie, name, bytes, type = 'text/plain') {
  const mp = multipartBody([{ name: 'file', filename: name, contentType: type, bytes }]);
  return app.raw('POST', '/files', {
    body: mp.body,
    headers: { ...mp.headers, ...(cookie ? { cookie } : {}) },
  });
}

async function uploadPart(app, cookie, { fileId, uploadId, partNumber, bytes }) {
  return app.raw(
    'PUT',
    `/files/part?fileId=${fileId}&uploadId=${encodeURIComponent(uploadId)}&partNumber=${partNumber}`,
    { body: bytes, headers: { ...(cookie ? { cookie } : {}) } }
  );
}

test('小文件表单直传:下载逐字节一致、删除生效、未登录拒绝', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);

  const data = new TextEncoder().encode('你好,vault 文件');
  const anon = await formUpload(app, '', '匿名.txt', data);
  assert.equal(anon.status, 303, '未登录应重定向到登录页');

  const uploaded = await formUpload(app, cookie, '笔记.txt', data);
  assert.equal(uploaded.status, 303);

  const page = await app.request('GET', '/', undefined, { cookie });
  assert.match(page.data, /文件存储/);
  assert.match(page.data, /笔记\.txt/);
  assert.match(page.data, /上传文件/);

  const db = await app.db();
  const row = await db.prepare('SELECT * FROM vault_files').first();
  assert.ok(row);
  assert.equal(row.name, '笔记.txt');
  assert.equal(row.size, data.length);

  const dl = await app.raw('GET', `/files/download?fileId=${row.id}`, { headers: { cookie } });
  assert.equal(dl.status, 200);
  const downloaded = new Uint8Array(await dl.arrayBuffer());
  assert.equal(Buffer.from(downloaded).compare(Buffer.from(data)), 0, '下载应逐字节一致');
  assert.match(dl.headers.get('content-disposition') ?? '', /filename\*=UTF-8''/);
  assert.match(dl.headers.get('content-disposition') ?? '', /%E7%AC%94%E8%AE%B0/); // 笔记 的 UTF-8 百分号编码
  assert.equal(dl.headers.get('cache-control'), 'no-store');

  const del = await post(app, '/files/delete', { fileId: row.id }, { cookie });
  assert.equal(del.status, 303);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM vault_files').first()).n, 0);
  const missing = await app.raw('GET', `/files/download?fileId=${row.id}`, { headers: { cookie } });
  assert.equal(missing.status, 404);
  const bucket = await app.r2();
  const r2Object = await bucket.get(`f/${row.id}`);
  assert.equal(r2Object, null, '删除应同时移除 R2 对象');
});

test('大文件分片上传:21MB 分 3 片合并,下载逐字节一致', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);

  const PART = 10 * 1024 * 1024;
  const total = 21 * 1024 * 1024;
  const data = makePatterned(total);

  const init = await app.request(
    'POST',
    '/files/init',
    { name: '备份.bin', size: total, content_type: 'application/octet-stream' },
    { cookie }
  );
  assert.equal(init.status, 200, JSON.stringify(init.data));
  assert.equal(init.data.totalParts, 3);
  assert.equal(init.data.partSize, PART);
  const { fileId, uploadId } = init.data;

  const etags = [];
  for (let n = 1; n <= 3; n += 1) {
    const part = data.slice((n - 1) * PART, Math.min(total, n * PART));
    const res = await uploadPart(app, cookie, { fileId, uploadId, partNumber: n, bytes: part });
    const body = await res.json();
    assert.equal(res.status, 200, JSON.stringify(body));
    assert.ok(body.etag, `第 ${n} 片应返回 etag`);
    etags.push({ partNumber: n, etag: body.etag });
  }

  const complete = await app.request(
    'POST',
    '/files/complete',
    { fileId, uploadId, parts: etags },
    { cookie }
  );
  assert.equal(complete.status, 200, JSON.stringify(complete.data));

  const dl = await app.raw('GET', `/files/download?fileId=${fileId}`, { headers: { cookie } });
  assert.equal(dl.status, 200);
  const downloaded = new Uint8Array(await dl.arrayBuffer());
  assert.equal(downloaded.length, total);
  assert.equal(sha256Hex(downloaded), sha256Hex(data), '分片合并后应逐字节一致');

  const uploadsLeft = await (await app.db())
    .prepare('SELECT COUNT(*) AS n FROM vault_uploads')
    .first();
  assert.equal(uploadsLeft.n, 0, '完成后应清理上传状态');
});

test('分片上传校验:错尺寸/错 uploadId/缺片均拒绝', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);

  const PART = 10 * 1024 * 1024;
  const total = 11 * 1024 * 1024;
  const init = await app.request('POST', '/files/init', { name: 'x.bin', size: total }, { cookie });
  assert.equal(init.status, 200);
  const { fileId, uploadId } = init.data;

  const wrongSize = await uploadPart(app, cookie, {
    fileId,
    uploadId,
    partNumber: 1,
    bytes: makePatterned(PART - 1),
  });
  assert.equal(wrongSize.status, 400);
  assert.equal((await wrongSize.json()).error, 'bad_part_size');

  const wrongUpload = await uploadPart(app, cookie, {
    fileId,
    uploadId: uploadId + 'x',
    partNumber: 1,
    bytes: makePatterned(PART),
  });
  assert.equal(wrongUpload.status, 400);
  assert.equal((await wrongUpload.json()).error, 'invalid_part');

  const missingParts = await app.request(
    'POST',
    '/files/complete',
    { fileId, uploadId, parts: [{ partNumber: 1, etag: 'e1' }] },
    { cookie }
  );
  assert.equal(missingParts.status, 400);
  assert.equal(missingParts.data.error, 'incomplete');

  // 补齐后应成功
  const p1 = await uploadPart(app, cookie, {
    fileId,
    uploadId,
    partNumber: 1,
    bytes: makePatterned(PART),
  });
  assert.equal(p1.status, 200);
  const p2 = await uploadPart(app, cookie, {
    fileId,
    uploadId,
    partNumber: 2,
    bytes: makePatterned(total - PART),
  });
  assert.equal(p2.status, 200);
  const complete = await app.request(
    'POST',
    '/files/complete',
    {
      fileId,
      uploadId,
      parts: [
        { partNumber: 1, etag: (await p1.json()).etag },
        { partNumber: 2, etag: (await p2.json()).etag },
      ],
    },
    { cookie }
  );
  assert.equal(complete.status, 200, JSON.stringify(complete.data));
});

test('断点续传:重复上传已完成的分片是幂等的', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);

  const PART = 10 * 1024 * 1024;
  const total = 11 * 1024 * 1024;
  const data = makePatterned(total);
  const init = await app.request('POST', '/files/init', { name: 'r.bin', size: total }, { cookie });
  const { fileId, uploadId } = init.data;

  const p1a = await uploadPart(app, cookie, {
    fileId,
    uploadId,
    partNumber: 1,
    bytes: data.slice(0, PART),
  });
  assert.equal(p1a.status, 200);
  const p1b = await uploadPart(app, cookie, {
    fileId,
    uploadId,
    partNumber: 1,
    bytes: data.slice(0, PART),
  });
  assert.equal(p1b.status, 200, '重传已完成分片应幂等成功');
  const p2 = await uploadPart(app, cookie, {
    fileId,
    uploadId,
    partNumber: 2,
    bytes: data.slice(PART),
  });
  assert.equal(p2.status, 200);
  const complete = await app.request(
    'POST',
    '/files/complete',
    {
      fileId,
      uploadId,
      parts: [
        { partNumber: 1, etag: (await p1b.json()).etag },
        { partNumber: 2, etag: (await p2.json()).etag },
      ],
    },
    { cookie }
  );
  assert.equal(complete.status, 200, JSON.stringify(complete.data));
});

test('文件限额:表单直传 >20MB 与 init >100MB 均拒绝', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);

  const overForm = await formUpload(app, cookie, 'big.bin', makePatterned(21 * 1024 * 1024));
  assert.equal(overForm.status, 400);
  assert.match(await overForm.text(), /表单直传限/);

  const overMax = await app.request(
    'POST',
    '/files/init',
    { name: 'huge.bin', size: 100 * 1024 * 1024 + 1 },
    { cookie }
  );
  assert.equal(overMax.status, 400);
  assert.equal(overMax.data.error, 'too_large');
});

test('CSP 只放行上传脚本自身的哈希,页面脚本与 CSP 一致', async (t) => {
  const app = await vaultBackend();
  t.after(() => app.dispose());
  const login = await post(app, '/login', { password: 'correct-horse' });
  const cookie = sessionCookie(login);
  const page = await app.request('GET', '/', undefined, { cookie });
  const csp = page.headers.get('content-security-policy') ?? '';
  const hashMatch = csp.match(/script-src 'sha256-([A-Za-z0-9+/=]+)'/);
  assert.ok(hashMatch, 'CSP 应声明 script-src 哈希');
  const scriptMatch = page.data.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, '页面应内嵌上传脚本');
  const actual = crypto.createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');
  assert.equal(hashMatch[1], actual, 'CSP 哈希必须与页面脚本逐字节一致');
});
