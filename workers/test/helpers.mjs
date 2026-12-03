import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { fileURLToPath } from 'node:url';

const entry = fileURLToPath(new URL('../src/index.ts', import.meta.url));
let bundle;

async function readResponse(response) {
  const raw = await response.text();
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    data = raw;
  }
  return { status: response.status, headers: response.headers, data };
}

/** 每个用例使用独立临时 D1；只通过真实 Worker HTTP 接口断言行为。 */
export async function createBackend(options = {}) {
  bundle ??= build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
  });
  const code = (await bundle).outputFiles[0].text;
  const config = convertV4MiniflareOptions({
    modules: true,
    script: code,
    compatibilityDate: '2026-08-01',
    d1Databases: ['DB'],
    r2Buckets: ['VAULT_FILES'],
    host: '127.0.0.1',
    port: 0,
    cf: false,
    assets: {
      directory: fileURLToPath(new URL('../../admin/', import.meta.url)),
      binding: 'ASSETS',
      run_worker_first: true,
      routerConfig: { has_user_worker: true },
    },
    ...options,
    bindings: {
      TEAM_DOMAIN: '',
      POLICY_AUD: '',
      CF_ACCOUNT_ID: '',
      CF_PAGES_PROJECT: '',
      CF_API_TOKEN: '',
      BUILD_TOKEN: '',
      ALLOW_INSECURE_DEV: '1',
      ...options.bindings,
    },
  });
  config.telemetry = { enabled: false };
  const worker = new Miniflare(config);
  const url = String(await worker.ready);
  return {
    url,
    async request(method, path, body, headers = {}, init = {}) {
      // 字符串视为已序列化的请求体，便于构造接近上限的原始载荷。
      const payload =
        body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
      const response = await worker.dispatchFetch(new URL(path, url), {
        method,
        headers: {
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...headers,
        },
        body: payload,
        // 允许用例关闭自动跟随重定向(如断言 303 + Set-Cookie)。
        ...init,
      });
      return readResponse(response);
    },
    // 流式发送可避免服务端按 Content-Length 提前拒绝时客户端仍在写大请求体。
    async requestStream(method, path, text, headers = {}) {
      const encoder = new TextEncoder();
      const stream = new ReadableStream({
        start(controller) {
          for (let offset = 0; offset < text.length; offset += 1_000_000)
            controller.enqueue(encoder.encode(text.slice(offset, offset + 1_000_000)));
          controller.close();
        },
      });
      const response = await worker.dispatchFetch(new URL(path, url), {
        method,
        headers: { 'content-type': 'application/json', ...headers },
        body: stream,
        duplex: 'half',
      });
      return readResponse(response);
    },
    db: () => worker.getD1Database('DB'),
    r2: () => worker.getR2Bucket('VAULT_FILES'),
    // 透传二进制/表单请求体(FormData、Buffer、Uint8Array)，用于文件上传与分片。
    // 不做 JSON 序列化，也不预设 content-type。
    // 响应体在 fetch 返回后立即缓冲:若留到断言处再读，并行负载下流可能已被
    // 扰动(disturbed)，迟到的 json()/text() 会抛 "Body has already been read" 造成 flaky。
    raw: async (method, path, { body, headers = {}, init = {} } = {}) => {
      const response = await worker.dispatchFetch(new URL(path, url), {
        method,
        headers,
        body,
        duplex: 'half',
        redirect: 'manual',
        ...init,
      });
      const buffer = Buffer.from(await response.arrayBuffer());
      return {
        status: response.status,
        headers: response.headers,
        text: async () => buffer.toString('utf8'),
        json: async () => JSON.parse(buffer.toString('utf8')),
        arrayBuffer: async () => buffer,
      };
    },
    dispose: () => worker.dispose(),
  };
}

/**
 * 手工构造 multipart/form-data 请求体。
 * miniflare 内置的 undici 不认识 Node 全局 FormData(实例判断失败后 body 被降级为
 * text/plain),所以测试里不用 FormData 对象,直接拼字节 + 显式 boundary。
 */
export function multipartBody(fields) {
  const boundary = `----menav-test-boundary-${Math.random().toString(36).slice(2)}`;
  const parts = [];
  for (const f of fields) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\n` +
          `Content-Disposition: form-data; name="${f.name}"; filename="${f.filename}"\r\n` +
          `Content-Type: ${f.contentType}\r\n\r\n`
      )
    );
    parts.push(Buffer.from(f.bytes));
    parts.push(Buffer.from('\r\n'));
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`));
  return {
    headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
    body: new Uint8Array(Buffer.concat(parts)),
  };
}

export const BOOKMARK_HTML =
  '<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>' +
  '<DT><H3>开发工具</H3><DL><p><DT><A HREF="https://example.com">Example</A>' +
  '</DL><p></DL><p>';
