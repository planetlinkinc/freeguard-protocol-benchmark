/**
 * FreeGuard VPN — Abuse-Guarded Cloudflare Edge Speed Test Worker
 *
 * Zero external runtime dependencies.
 * Endpoints:
 *   GET  /__meta           Edge PoP + connection metadata (JSON)
 *   GET  /__down?bytes=<N> Deterministic 64 KB chunked stream (1..25 MB, default 1 MB)
 *   POST /__up             Streaming upload sink capped at 10 MB (JSON)
 *   OPTIONS                Strict-allowlist CORS preflight
 */

export const MAX_DOWNLOAD_BYTES = 26214400; // 25 MiB
export const MAX_UPLOAD_BYTES = 10485760; // 10 MiB
export const DEFAULT_DOWNLOAD_BYTES = 1048576; // 1 MiB
export const CHUNK_SIZE_BYTES = 65536; // 64 KiB

const EXACT_ALLOWED_ORIGINS = new Set([
  'https://freeguardvpn.com',
  'https://www.freeguardvpn.com',
  'https://web.freeguards.com',
]);

const LOCAL_DEV_ORIGIN_RE = /^http:\/\/(?:localhost|127\.0\.0\.1):([1-9]\d{0,4})$/;

// Pre-computed deterministic, incompressible 64 KiB chunk (xorshift32, seed "FGSP").
const CHUNK_TEMPLATE = (() => {
  const buffer = new Uint8Array(CHUNK_SIZE_BYTES);
  let state = 0x46475350;
  for (let i = 0; i < buffer.length; i += 1) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    buffer[i] = state & 0xff;
  }
  return buffer;
})();

/**
 * Returns true only for explicitly allowlisted FreeGuard web origins
 * or local loopback dev servers with an explicit valid TCP port.
 *
 * @param {string | null | undefined} origin
 * @returns {boolean}
 */
export function isAllowedOrigin(origin) {
  if (typeof origin !== 'string' || origin.length === 0) {
    return false;
  }
  if (EXACT_ALLOWED_ORIGINS.has(origin)) {
    return true;
  }
  const match = LOCAL_DEV_ORIGIN_RE.exec(origin);
  if (!match) {
    return false;
  }
  const port = Number(match[1]);
  return port >= 1 && port <= 65535;
}

function buildBaseHeaders(origin, extra = {}) {
  const headers = new Headers({
    'Cache-Control': 'no-store',
    Vary: 'Origin',
    'X-Content-Type-Options': 'nosniff',
    ...extra,
  });

  if (origin !== null && isAllowedOrigin(origin)) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Timing-Allow-Origin', origin);
    headers.set('Access-Control-Expose-Headers', 'Content-Length');
  }

  return headers;
}

function jsonResponse(payload, status, origin, extraHeaders = {}) {
  const headers = buildBaseHeaders(origin, {
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  return new Response(JSON.stringify(payload), { status, headers });
}

function handleOptions(origin) {
  const headers = buildBaseHeaders(origin, {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Cache-Control',
    'Access-Control-Max-Age': '86400',
  });
  return new Response(null, { status: 204, headers });
}

function handleMeta(request, origin) {
  const cf = request.cf && typeof request.cf === 'object' ? request.cf : {};
  const payload = {
    colo: typeof cf.colo === 'string' && cf.colo.length > 0 ? cf.colo : 'unknown',
    country: typeof cf.country === 'string' && cf.country.length > 0 ? cf.country : null,
    city: typeof cf.city === 'string' && cf.city.length > 0 ? cf.city : null,
    asn: typeof cf.asn === 'number' && Number.isFinite(cf.asn) ? cf.asn : null,
    asOrganization:
      typeof cf.asOrganization === 'string' && cf.asOrganization.length > 0
        ? cf.asOrganization
        : null,
    httpProtocol:
      typeof cf.httpProtocol === 'string' && cf.httpProtocol.length > 0
        ? cf.httpProtocol
        : 'unknown',
    tlsVersion:
      typeof cf.tlsVersion === 'string' && cf.tlsVersion.length > 0
        ? cf.tlsVersion
        : 'unknown',
    clientIp: request.headers.get('CF-Connecting-IP') || null,
    serverTime: new Date().toISOString(),
  };
  return jsonResponse(payload, 200, origin);
}

function parseDownloadBytes(rawBytes) {
  if (rawBytes === null) {
    return DEFAULT_DOWNLOAD_BYTES;
  }
  if (!/^\d+$/.test(rawBytes)) {
    return null;
  }
  const parsed = Number(rawBytes);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_DOWNLOAD_BYTES) {
    return null;
  }
  return parsed;
}

function handleDown(url, origin) {
  const totalBytes = parseDownloadBytes(url.searchParams.get('bytes'));
  if (totalBytes === null) {
    return jsonResponse(
      { error: 'invalid_bytes', min: 1, max: MAX_DOWNLOAD_BYTES },
      400,
      origin
    );
  }

  let remaining = totalBytes;
  const stream = new ReadableStream({
    pull(controller) {
      if (remaining <= 0) {
        controller.close();
        return;
      }
      const size = Math.min(CHUNK_SIZE_BYTES, remaining);
      remaining -= size;
      controller.enqueue(
        size === CHUNK_SIZE_BYTES ? CHUNK_TEMPLATE : CHUNK_TEMPLATE.subarray(0, size)
      );
    },
  });

  const headers = buildBaseHeaders(origin, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(totalBytes),
  });
  return new Response(stream, { status: 200, headers });
}

async function cancelBodyQuietly(body) {
  if (!body || typeof body.cancel !== 'function') {
    return;
  }
  try {
    await body.cancel('rejected');
  } catch {
    // Ignore cancel errors on already-closed or locked streams.
  }
}

async function handleUp(request, origin) {
  const rawContentLength = request.headers.get('Content-Length');
  if (rawContentLength !== null) {
    const trimmed = rawContentLength.trim();
    if (!/^\d+$/.test(trimmed)) {
      await cancelBodyQuietly(request.body);
      return jsonResponse({ error: 'invalid_content_length' }, 400, origin);
    }
    const declaredBytes = Number(trimmed);
    if (!Number.isSafeInteger(declaredBytes) || declaredBytes > MAX_UPLOAD_BYTES) {
      await cancelBodyQuietly(request.body);
      return jsonResponse(
        { error: 'payload_too_large', maxBytes: MAX_UPLOAD_BYTES },
        413,
        origin
      );
    }
  }

  let receivedBytes = 0;
  if (request.body) {
    const reader = request.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        const chunkBytes = value ? (value.byteLength ?? value.length ?? 0) : 0;
        receivedBytes += chunkBytes;
        if (receivedBytes > MAX_UPLOAD_BYTES) {
          try {
            await reader.cancel('payload_too_large');
          } catch {
            // Ignore cancel errors on already-closing streams.
          }
          return jsonResponse(
            { error: 'payload_too_large', maxBytes: MAX_UPLOAD_BYTES },
            413,
            origin
          );
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  return jsonResponse(
    { receivedBytes, serverTime: new Date().toISOString() },
    200,
    origin
  );
}

export default {
  async fetch(request) {
    const origin = request.headers.get('Origin');

    // Enforce strict CORS allowlist whenever an Origin header is supplied.
    if (origin !== null && !isAllowedOrigin(origin)) {
      await cancelBodyQuietly(request.body);
      return jsonResponse({ error: 'origin_not_allowed' }, 403, null);
    }

    if (request.method === 'OPTIONS') {
      return handleOptions(origin);
    }

    const url = new URL(request.url);

    if (url.pathname === '/__meta') {
      if (request.method !== 'GET') {
        return jsonResponse({ error: 'method_not_allowed' }, 405, origin, {
          Allow: 'GET, OPTIONS',
        });
      }
      return handleMeta(request, origin);
    }

    if (url.pathname === '/__down') {
      if (request.method !== 'GET') {
        return jsonResponse({ error: 'method_not_allowed' }, 405, origin, {
          Allow: 'GET, OPTIONS',
        });
      }
      return handleDown(url, origin);
    }

    if (url.pathname === '/__up') {
      if (request.method !== 'POST') {
        return jsonResponse({ error: 'method_not_allowed' }, 405, origin, {
          Allow: 'POST, OPTIONS',
        });
      }
      return handleUp(request, origin);
    }

    await cancelBodyQuietly(request.body);
    return jsonResponse({ error: 'not_found' }, 404, origin);
  },
};
