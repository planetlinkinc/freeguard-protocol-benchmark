#!/usr/bin/env node
/**
 * FreeGuard VPN — Open-Source Reproducible Protocol Verification & Benchmark CLI
 *
 * Zero external runtime dependencies — Node.js 18+ built-ins only.
 *
 * Supports:
 *   1. FreeGuard Edge Worker mode (`/__meta` + `/__down`), e.g. https://speed.freeguardvpn.com
 *   2. Generic HTTPS probe mode (any user-provided HTTPS URL for TLS/HTTP RTT timing)
 *
 * Honesty & privacy guarantees:
 *   - Discards the 1st warm-up RTT sample when >= 2 valid samples succeed.
 *   - Enforces strict AbortController timeouts covering BOTH headers and stream body drain.
 *   - Records HTTP errors, network failures, truncated streams, and timeouts honestly in `report.errors`.
 *   - Never emits client IP addresses into shareable JSON or Markdown reports.
 *   - Never makes network calls when invoked with `--help` or without `--endpoint`.
 */

import { pathToFileURL } from 'node:url';

export const DEFAULT_PINGS = 6;
export const MIN_PINGS = 1;
export const MAX_PINGS = 20;

export const DEFAULT_BYTES = 1048576; // 1 MiB
export const MIN_BYTES = 0;
export const MAX_BYTES = 10485760; // 10 MiB

export const DEFAULT_TIMEOUT_MS = 15000;
export const MIN_CLI_TIMEOUT_MS = 500;
export const MAX_TIMEOUT_MS = 60000;

export const DEFAULT_FORMAT = 'markdown';
export const DEFAULT_LABEL = 'unlabeled';
export const MAX_LABEL_LENGTH = 120;

const META_MAX_BYTES = 1048576; // 1 MiB safety cap for JSON metadata bodies
const ALLOWED_FORMATS = new Set(['markdown', 'json']);
const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  '0.0.0.0',
]);

function round1(value) {
  return Math.round(value * 10) / 10;
}

function round2(value) {
  return Math.round(value * 100) / 100;
}

function defaultNow() {
  if (
    typeof performance !== 'undefined' &&
    typeof performance.now === 'function'
  ) {
    return performance.now();
  }
  return Date.now();
}

function createAbortError(reason) {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  if (typeof DOMException !== 'undefined') {
    return new DOMException(
      reason instanceof Error ? reason.message : 'Request aborted.',
      'AbortError',
    );
  }
  const err = new Error(
    reason instanceof Error ? reason.message : 'Request aborted.',
  );
  err.name = 'AbortError';
  return err;
}

function createTimeoutError(timeoutMs, cause) {
  const err = new Error(`Request timed out after ${timeoutMs}ms`);
  err.name = 'TimeoutError';
  err.code = 'BENCH_TIMEOUT';
  if (cause !== undefined) {
    err.cause = cause;
  }
  return err;
}

function isDisallowedIpv4(a, b) {
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback (handled separately for exact 127.0.0.1)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isDisallowedHost(hostname, isLoopback) {
  if (isLoopback) {
    return false;
  }
  const normalized = String(hostname || '')
    .toLowerCase()
    .replace(/\.+$/, '');
  if (!normalized) {
    return true;
  }
  if (
    BLOCKED_HOSTNAMES.has(normalized) ||
    normalized === 'localhost' ||
    normalized.endsWith('.localhost') ||
    normalized.endsWith('.local') ||
    normalized.endsWith('.internal')
  ) {
    return true;
  }

  // IPv4 literal (WHATWG URL normalizes hex/octal/integer forms to dotted quad)
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(
    normalized,
  );
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) {
      return true;
    }
    return isDisallowedIpv4(octets[0], octets[1]);
  }

  // IPv6 literal
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    const inner = normalized.slice(1, -1).toLowerCase();
    if (inner === '::' || inner === '0:0:0:0:0:0:0:0') {
      return true;
    }
    if (/^fe[89ab][0-9a-f]:/.test(inner)) {
      return true; // fe80::/10 link-local
    }
    if (/^f[cd][0-9a-f]{2}:/.test(inner)) {
      return true; // fc00::/7 ULA
    }
    if (/^ff[0-9a-f]{2}:/i.test(inner)) {
      return true; // ff00::/8 multicast
    }
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(inner);
    if (mappedHex) {
      const hi = Number.parseInt(mappedHex[1], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      return isDisallowedIpv4(a, b);
    }
  }

  return false;
}

function validateEndpointUrl(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error('--endpoint must be a non-empty URL');
  }

  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid --endpoint URL: ${raw}`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(
      `Unsupported URL scheme "${parsed.protocol}" — only https:// (or loopback http://) is allowed`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new Error('Endpoint URL must not contain embedded credentials');
  }

  const rawHostname = parsed.hostname.toLowerCase();
  const hostname = rawHostname.replace(/\.+$/, '');
  if (!hostname) {
    throw new Error('Endpoint URL is missing a hostname');
  }

  // Exact loopback forms only (trailing-dot FQDNs such as localhost. are rejected).
  const isLoopback =
    rawHostname === 'localhost' ||
    rawHostname === '127.0.0.1' ||
    rawHostname === '[::1]';

  if (parsed.protocol === 'http:' && !isLoopback) {
    throw new Error(
      'Remote endpoints must use https://; http:// is permitted only for local loopback (localhost, 127.0.0.1, [::1])',
    );
  }

  if (isDisallowedHost(hostname, isLoopback)) {
    throw new Error(
      `Disallowed private, link-local, or metadata host: ${hostname}`,
    );
  }

  return parsed.toString();
}

function parseStrictInt(raw, flagName, min, max) {
  if (typeof raw !== 'string' || !/^-?\d+$/.test(raw.trim())) {
    throw new Error(
      `${flagName} must be an integer between ${min} and ${max} (received: "${raw}")`,
    );
  }
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(
      `${flagName} must be an integer between ${min} and ${max} (received: ${raw})`,
    );
  }
  return value;
}

function validateLabel(raw) {
  if (typeof raw !== 'string') {
    throw new Error('--label must be a non-empty single-line string');
  }
  if (/[\r\n]/.test(raw)) {
    throw new Error('--label must be a single-line string');
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_LABEL_LENGTH) {
    throw new Error(
      `--label must be 1..${MAX_LABEL_LENGTH} non-whitespace characters`,
    );
  }
  return trimmed;
}

/**
 * Parses and validates CLI arguments.
 *
 * @param {string[]} argv
 * @returns {{
 *   help: boolean,
 *   endpoint: string | null,
 *   label: string,
 *   pings: number,
 *   bytes: number,
 *   timeoutMs: number,
 *   format: 'markdown' | 'json',
 * }}
 */
export function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new Error('argv must be an array of strings');
  }

  const parsed = {
    help: false,
    endpoint: null,
    label: DEFAULT_LABEL,
    pings: DEFAULT_PINGS,
    bytes: DEFAULT_BYTES,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    format: DEFAULT_FORMAT,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = String(argv[i]);

    if (token === '--help' || token === '-h') {
      parsed.help = true;
      continue;
    }

    if (!token.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${token}`);
    }

    let flag = token;
    let value;
    const eqIndex = token.indexOf('=');
    if (eqIndex !== -1) {
      flag = token.slice(0, eqIndex);
      value = token.slice(eqIndex + 1);
    } else {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for ${flag}`);
      }
      i += 1;
      value = String(argv[i]);
    }

    switch (flag) {
      case '--endpoint':
      case '--target':
        parsed.endpoint = validateEndpointUrl(value);
        break;
      case '--label':
        parsed.label = validateLabel(value);
        break;
      case '--pings':
        parsed.pings = parseStrictInt(value, '--pings', MIN_PINGS, MAX_PINGS);
        break;
      case '--bytes':
        parsed.bytes = parseStrictInt(value, '--bytes', MIN_BYTES, MAX_BYTES);
        break;
      case '--timeout-ms':
        parsed.timeoutMs = parseStrictInt(
          value,
          '--timeout-ms',
          MIN_CLI_TIMEOUT_MS,
          MAX_TIMEOUT_MS,
        );
        break;
      case '--format': {
        const normalized = String(value).trim().toLowerCase();
        if (!ALLOWED_FORMATS.has(normalized)) {
          throw new Error(
            `--format must be "markdown" or "json" (received: "${value}")`,
          );
        }
        parsed.format = normalized;
        break;
      }
      default:
        throw new Error(`Unknown option: ${flag}`);
    }
  }

  return parsed;
}

/**
 * Computes latency summary statistics from RTT samples in milliseconds.
 * Discards the 1st warm-up sample whenever >= 2 valid samples are present.
 * Returns null metrics (never misleading 0ms or NaN) when zero valid samples exist.
 *
 * @param {number[]} samples
 * @returns {{
 *   count: number,
 *   medianMs: number | null,
 *   minMs: number | null,
 *   maxMs: number | null,
 *   jitterMs: number | null,
 * }}
 */
export function computeStats(samples) {
  if (!Array.isArray(samples) || samples.length === 0) {
    return {
      count: 0,
      medianMs: null,
      minMs: null,
      maxMs: null,
      jitterMs: null,
    };
  }

  const valid = samples.filter(
    (sample) =>
      typeof sample === 'number' && Number.isFinite(sample) && sample >= 0,
  );
  if (valid.length === 0) {
    return {
      count: 0,
      medianMs: null,
      minMs: null,
      maxMs: null,
      jitterMs: null,
    };
  }

  const effective = valid.length >= 2 ? valid.slice(1) : valid;
  const sorted = [...effective].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const rawMedian =
    sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;

  let jitterSum = 0;
  for (let i = 1; i < effective.length; i += 1) {
    jitterSum += Math.abs(effective[i] - effective[i - 1]);
  }
  const rawJitter =
    effective.length >= 2 ? jitterSum / (effective.length - 1) : 0;

  return {
    count: effective.length,
    medianMs: round1(rawMedian),
    minMs: round1(sorted[0]),
    maxMs: round1(sorted[sorted.length - 1]),
    jitterMs: round1(rawJitter),
  };
}

function computeMbps(bytes, durationMs) {
  if (
    typeof bytes !== 'number' ||
    typeof durationMs !== 'number' ||
    !Number.isFinite(bytes) ||
    !Number.isFinite(durationMs) ||
    bytes <= 0 ||
    durationMs <= 0
  ) {
    return 0;
  }
  const mbps = (bytes * 8) / (durationMs * 1000);
  return Number.isFinite(mbps) ? round2(mbps) : 0;
}

async function cancelResponseBody(response) {
  if (!response?.body || typeof response.body.cancel !== 'function') {
    return;
  }
  try {
    await response.body.cancel('discarded');
  } catch {
    // Ignore errors on already-closed or locked streams.
  }
}

async function readResponseBodyWithAbort(
  response,
  signal,
  { collectText = false, maxBytes = Infinity } = {},
) {
  if (signal?.aborted) {
    await cancelResponseBody(response);
    throw createAbortError(signal.reason);
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = collectText ? [] : null;
    let totalBytes = 0;
    let onAbort = null;

    try {
      const abortPromise = signal
        ? new Promise((_, reject) => {
            onAbort = () => {
              reject(createAbortError(signal.reason));
              reader.cancel('aborted').catch(() => {});
            };
            signal.addEventListener('abort', onAbort, { once: true });
          })
        : null;

      while (true) {
        if (signal?.aborted) {
          await reader.cancel('aborted').catch(() => {});
          throw createAbortError(signal.reason);
        }

        const readPromise = reader.read();
        if (abortPromise) {
          readPromise.catch(() => {});
        }

        const { done, value } = abortPromise
          ? await Promise.race([readPromise, abortPromise])
          : await readPromise;

        // Guard against reader.cancel() settling readPromise with { done: true }
        // before abortPromise rejects — stalled streams must NEVER resolve as 0-byte success.
        if (signal?.aborted) {
          throw createAbortError(signal.reason);
        }

        if (done) {
          break;
        }

        if (value) {
          const chunkLen = value.byteLength ?? value.length ?? 0;
          totalBytes += chunkLen;
          if (totalBytes > maxBytes) {
            await reader.cancel('size_limit').catch(() => {});
            const err = new Error(
              `Response body exceeded safety limit of ${maxBytes} bytes`,
            );
            err.code = 'STREAM_SIZE_LIMIT';
            throw err;
          }
          if (chunks) {
            chunks.push(
              value instanceof Uint8Array
                ? value
                : new Uint8Array(
                    value.buffer,
                    value.byteOffset,
                    value.byteLength,
                  ),
            );
          }
        }
      }

      if (signal?.aborted) {
        throw createAbortError(signal.reason);
      }

      let text = '';
      if (chunks) {
        const decoder = new TextDecoder();
        for (const chunk of chunks) {
          text += decoder.decode(chunk, { stream: true });
        }
        text += decoder.decode();
      }

      return { totalBytes, text };
    } finally {
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
      try {
        reader.releaseLock();
      } catch {
        // Reader may still be unwinding after an abort-triggered cancel().
      }
    }
  }

  let onAbort = null;
  try {
    const abortPromise = signal
      ? new Promise((_, reject) => {
          onAbort = () => reject(createAbortError(signal.reason));
          signal.addEventListener('abort', onAbort, { once: true });
        })
      : null;

    const bodyPromise = collectText ? response.text() : response.arrayBuffer();
    if (abortPromise) {
      bodyPromise.catch(() => {});
    }

    const result = abortPromise
      ? await Promise.race([bodyPromise, abortPromise])
      : await bodyPromise;

    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    if (collectText) {
      const str = typeof result === 'string' ? result : '';
      return {
        totalBytes: new TextEncoder().encode(str).byteLength,
        text: str,
      };
    }

    return { totalBytes: result?.byteLength ?? 0, text: '' };
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}

async function executeWithTimeout(timeoutMs, fn) {
  const controller = new AbortController();
  let timedOut = false;

  const timerId = setTimeout(() => {
    timedOut = true;
    controller.abort(createTimeoutError(timeoutMs));
  }, timeoutMs);

  try {
    return await fn(controller.signal);
  } catch (error) {
    if (timedOut) {
      throw createTimeoutError(timeoutMs, error);
    }
    throw error;
  } finally {
    clearTimeout(timerId);
  }
}

function isEdgeWorkerMeta(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return false;
  }
  const hasServerTime =
    typeof payload.serverTime === 'string' && payload.serverTime.length > 0;
  const hasEdgeField =
    'colo' in payload || 'httpProtocol' in payload || 'tlsVersion' in payload;
  return hasServerTime && hasEdgeField;
}

function normalizeEdgeMeta(raw) {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const cleanStr = (val) =>
    typeof val === 'string' && val.trim().length > 0 && val !== 'unknown'
      ? val.trim()
      : null;

  // Intentionally excludes `clientIp` so shareable reports never leak client IPs.
  return {
    colo: cleanStr(raw.colo),
    country: cleanStr(raw.country),
    city: cleanStr(raw.city),
    asn:
      typeof raw.asn === 'number' && Number.isFinite(raw.asn) ? raw.asn : null,
    asOrganization: cleanStr(raw.asOrganization),
    httpProtocol: cleanStr(raw.httpProtocol),
    tlsVersion: cleanStr(raw.tlsVersion),
  };
}

function classifyError(phase, attempt, error) {
  if (error?.code === 'BENCH_TIMEOUT' || error?.name === 'TimeoutError') {
    return {
      phase,
      attempt,
      type: 'timeout',
      status: null,
      message: error.message || 'Request timed out',
    };
  }
  if (error?.code === 'BENCH_HTTP_ERROR') {
    return {
      phase,
      attempt,
      type: 'http_error',
      status: typeof error.status === 'number' ? error.status : null,
      message: error.message || 'HTTP error response',
    };
  }
  if (error?.code === 'BENCH_INVALID_RESPONSE') {
    return {
      phase,
      attempt,
      type: 'invalid_response',
      status: typeof error.status === 'number' ? error.status : null,
      message: error.message || 'Invalid response payload',
    };
  }
  if (
    error?.code === 'BENCH_STREAM_ERROR' ||
    error?.code === 'STREAM_SIZE_LIMIT'
  ) {
    return {
      phase,
      attempt,
      type: 'stream_error',
      status: typeof error.status === 'number' ? error.status : null,
      message: error.message || 'Stream error',
    };
  }
  return {
    phase,
    attempt,
    type: 'network_error',
    status: null,
    message: error?.message || 'Network request failed',
  };
}

function createCodedError(code, message, status = null) {
  const err = new Error(message);
  err.code = code;
  if (status !== null) {
    err.status = status;
  }
  return err;
}

async function runEdgeMetaProbe(
  fetchImpl,
  nowImpl,
  workerBase,
  index,
  nonce,
  timeoutMs,
) {
  const url = `${workerBase}/__meta?n=${index}&t=${nonce}`;
  const startedAt = nowImpl();

  return executeWithTimeout(timeoutMs, async (signal) => {
    const res = await fetchImpl(url, {
      method: 'GET',
      cache: 'no-store',
      redirect: 'manual',
      headers: { 'Cache-Control': 'no-cache' },
      signal,
    });

    if (
      res.type === 'opaqueredirect' ||
      (res.status >= 300 && res.status < 400)
    ) {
      await cancelResponseBody(res);
      return {
        ok: false,
        status: res.status,
        notWorker: false,
        error: createCodedError(
          'BENCH_HTTP_ERROR',
          `Redirect HTTP ${res.status} blocked (redirects are not followed)`,
          res.status,
        ),
      };
    }

    if (!res.ok) {
      await cancelResponseBody(res);
      return {
        ok: false,
        status: res.status,
        notWorker: res.status === 404 || res.status === 405,
        error: createCodedError(
          'BENCH_HTTP_ERROR',
          `HTTP ${res.status} from /__meta`,
          res.status,
        ),
      };
    }

    const contentType = (res.headers.get('Content-Type') || '').toLowerCase();
    if (contentType.includes('text/html')) {
      await cancelResponseBody(res);
      return {
        ok: false,
        status: res.status,
        notWorker: true,
        error: createCodedError(
          'BENCH_INVALID_RESPONSE',
          'HTML response from /__meta',
          res.status,
        ),
      };
    }

    let text;
    try {
      ({ text } = await readResponseBodyWithAbort(res, signal, {
        collectText: true,
        maxBytes: META_MAX_BYTES,
      }));
    } catch (error) {
      if (error?.code === 'STREAM_SIZE_LIMIT') {
        return {
          ok: false,
          status: res.status,
          notWorker: true,
          error,
        };
      }
      throw error;
    }
    const elapsedMs = Math.max(0, nowImpl() - startedAt);

    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      return {
        ok: false,
        status: res.status,
        notWorker: true,
        error: createCodedError(
          'BENCH_INVALID_RESPONSE',
          'Non-JSON response from /__meta',
          res.status,
        ),
      };
    }

    if (!isEdgeWorkerMeta(payload)) {
      return {
        ok: false,
        status: res.status,
        notWorker: true,
        error: createCodedError(
          'BENCH_INVALID_RESPONSE',
          'Unexpected JSON schema from /__meta',
          res.status,
        ),
      };
    }

    return {
      ok: true,
      elapsedMs,
      meta: normalizeEdgeMeta(payload),
    };
  });
}

async function runGenericHttpsProbe(fetchImpl, nowImpl, targetUrl, timeoutMs) {
  const startedAt = nowImpl();

  return executeWithTimeout(timeoutMs, async (signal) => {
    const res = await fetchImpl(targetUrl, {
      method: 'GET',
      cache: 'no-store',
      redirect: 'manual',
      headers: { 'Cache-Control': 'no-cache' },
      signal,
    });

    if (
      res.type === 'opaqueredirect' ||
      (res.status >= 300 && res.status < 400)
    ) {
      await cancelResponseBody(res);
      throw createCodedError(
        'BENCH_HTTP_ERROR',
        `Redirect HTTP ${res.status} blocked (redirects are not followed)`,
        res.status,
      );
    }

    if (!res.ok) {
      await cancelResponseBody(res);
      throw createCodedError(
        'BENCH_HTTP_ERROR',
        `HTTP ${res.status} from ${targetUrl}`,
        res.status,
      );
    }

    await readResponseBodyWithAbort(res, signal, { collectText: false });
    const elapsedMs = Math.max(0, nowImpl() - startedAt);
    return { elapsedMs };
  });
}

/**
 * Executes a reproducible latency + optional download throughput verification suite.
 *
 * @param {{
 *   endpoint: string,
 *   label?: string,
 *   pings?: number,
 *   bytes?: number,
 *   timeoutMs?: number,
 *   fetchImpl?: typeof fetch,
 *   nowImpl?: () => number,
 * }} options
 */
export async function runBenchmarkSuite({
  endpoint,
  label = DEFAULT_LABEL,
  pings = DEFAULT_PINGS,
  bytes = DEFAULT_BYTES,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  fetchImpl = globalThis.fetch,
  nowImpl = defaultNow,
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetchImpl must be a function (requires Node.js 18+)');
  }
  if (typeof nowImpl !== 'function') {
    throw new Error('nowImpl must be a function');
  }

  const normalizedEndpoint = validateEndpointUrl(endpoint);
  const cleanLabel = validateLabel(label);

  if (!Number.isSafeInteger(pings) || pings < MIN_PINGS || pings > MAX_PINGS) {
    throw new Error(
      `pings must be an integer between ${MIN_PINGS} and ${MAX_PINGS}`,
    );
  }
  if (!Number.isSafeInteger(bytes) || bytes < MIN_BYTES || bytes > MAX_BYTES) {
    throw new Error(
      `bytes must be an integer between ${MIN_BYTES} and ${MAX_BYTES}`,
    );
  }
  if (
    typeof timeoutMs !== 'number' ||
    !Number.isFinite(timeoutMs) ||
    timeoutMs < 1 ||
    timeoutMs > MAX_TIMEOUT_MS
  ) {
    throw new Error(
      `timeoutMs must be a finite number between 1 and ${MAX_TIMEOUT_MS}`,
    );
  }

  const parsedUrl = new URL(normalizedEndpoint);
  const isWorkerCandidate =
    (parsedUrl.pathname === '/' && !parsedUrl.search) ||
    parsedUrl.pathname === '/__meta';
  const workerBase = parsedUrl.origin;

  let mode = isWorkerCandidate ? 'edge-worker' : 'https-probe';
  let meta = null;
  let download = null;
  const pingSamples = [];
  const errors = [];
  const nonce = Date.now();

  if (mode === 'edge-worker') {
    let switchedToHttpsProbe = false;

    for (let i = 0; i < pings; i += 1) {
      try {
        const probe = await runEdgeMetaProbe(
          fetchImpl,
          nowImpl,
          workerBase,
          i,
          nonce,
          timeoutMs,
        );
        if (probe.ok) {
          pingSamples.push(probe.elapsedMs);
          if (probe.meta) {
            meta = probe.meta;
          }
          continue;
        }

        // First probe returning 404/405 or non-worker response means a generic HTTPS host
        if (i === 0 && probe.notWorker) {
          mode = 'https-probe';
          switchedToHttpsProbe = true;
          break;
        }

        errors.push(classifyError('ping', i + 1, probe.error));
      } catch (error) {
        errors.push(classifyError('ping', i + 1, error));
      }
    }

    if (switchedToHttpsProbe) {
      for (let i = 0; i < pings; i += 1) {
        try {
          const probe = await runGenericHttpsProbe(
            fetchImpl,
            nowImpl,
            normalizedEndpoint,
            timeoutMs,
          );
          pingSamples.push(probe.elapsedMs);
        } catch (error) {
          errors.push(classifyError('ping', i + 1, error));
        }
      }
    }
  } else {
    for (let i = 0; i < pings; i += 1) {
      try {
        const probe = await runGenericHttpsProbe(
          fetchImpl,
          nowImpl,
          normalizedEndpoint,
          timeoutMs,
        );
        pingSamples.push(probe.elapsedMs);
      } catch (error) {
        errors.push(classifyError('ping', i + 1, error));
      }
    }
  }

  // Download throughput phase (edge-worker mode only when bytes > 0 and endpoint is reachable)
  if (mode === 'edge-worker' && bytes > 0 && pingSamples.length > 0) {
    const downUrl = `${workerBase}/__down?bytes=${bytes}&t=${nonce}`;
    const startedAt = nowImpl();

    try {
      const receivedBytes = await executeWithTimeout(
        timeoutMs,
        async (signal) => {
          const res = await fetchImpl(downUrl, {
            method: 'GET',
            cache: 'no-store',
            redirect: 'manual',
            headers: { 'Cache-Control': 'no-cache' },
            signal,
          });

          if (
            res.type === 'opaqueredirect' ||
            (res.status >= 300 && res.status < 400)
          ) {
            await cancelResponseBody(res);
            throw createCodedError(
              'BENCH_HTTP_ERROR',
              `Redirect HTTP ${res.status} blocked (redirects are not followed)`,
              res.status,
            );
          }

          if (!res.ok) {
            await cancelResponseBody(res);
            throw createCodedError(
              'BENCH_HTTP_ERROR',
              `HTTP ${res.status} from /__down`,
              res.status,
            );
          }

          const { totalBytes } = await readResponseBodyWithAbort(res, signal, {
            collectText: false,
          });
          return totalBytes;
        },
      );

      if (receivedBytes < bytes) {
        errors.push(
          classifyError(
            'download',
            1,
            createCodedError(
              'BENCH_STREAM_ERROR',
              `Truncated download stream: received ${receivedBytes} of ${bytes} bytes`,
            ),
          ),
        );
      } else {
        const durationMs = Math.max(0.1, nowImpl() - startedAt);
        download = {
          bytes: receivedBytes,
          requestedBytes: bytes,
          durationMs: round1(durationMs),
          mbps: computeMbps(receivedBytes, durationMs),
        };
      }
    } catch (error) {
      errors.push(classifyError('download', 1, error));
    }
  }

  const stats = computeStats(pingSamples);
  const succeeded = pingSamples.length;

  return {
    label: cleanLabel,
    endpoint: normalizedEndpoint,
    timestamp: new Date().toISOString(),
    mode,
    ping: {
      attempted: pings,
      succeeded,
      failed: pings - succeeded,
      warmupDiscarded: succeeded >= 2,
      count: stats.count,
      medianMs: stats.medianMs,
      minMs: stats.minMs,
      maxMs: stats.maxMs,
      jitterMs: stats.jitterMs,
      samplesMs: pingSamples.map(round1),
    },
    download,
    meta,
    errors,
  };
}

function escapeMdCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/[\r\n]+/g, ' ')
    .trim();
}

function formatMs(value) {
  return typeof value === 'number' && Number.isFinite(value)
    ? `${value.toFixed(1)} ms`
    : 'N/A';
}

function formatBytesHuman(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
    return 'N/A';
  }
  if (bytes >= 1048576) {
    return `${(bytes / 1048576).toFixed(2)} MiB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${bytes} B`;
}

/**
 * Formats a benchmark report object as a clean, copyable Markdown summary table
 * with honest methodology disclosures and zero undefined/NaN values.
 *
 * @param {object} report
 * @returns {string}
 */
export function formatMarkdownReport(report = {}) {
  const safeReport = report && typeof report === 'object' ? report : {};
  const label = escapeMdCell(safeReport.label || DEFAULT_LABEL);
  const endpoint = escapeMdCell(safeReport.endpoint || 'N/A');
  const timestamp = escapeMdCell(safeReport.timestamp || 'N/A');
  const modeLabel =
    safeReport.mode === 'edge-worker'
      ? 'Edge Worker (`/__meta` + `/__down`)'
      : safeReport.mode === 'https-probe'
        ? 'HTTPS Probe'
        : 'N/A';

  const ping =
    safeReport.ping && typeof safeReport.ping === 'object'
      ? safeReport.ping
      : {};
  const attempted =
    typeof ping.attempted === 'number' && Number.isFinite(ping.attempted)
      ? ping.attempted
      : 0;
  const count =
    typeof ping.count === 'number' && Number.isFinite(ping.count)
      ? ping.count
      : 0;
  const pingSummary =
    attempted > 0
      ? ping.warmupDiscarded
        ? `${count} measured / ${attempted} attempted (1st warm-up discarded)`
        : `${count} measured / ${attempted} attempted`
      : 'N/A';

  const minMax =
    typeof ping.minMs === 'number' &&
    Number.isFinite(ping.minMs) &&
    typeof ping.maxMs === 'number' &&
    Number.isFinite(ping.maxMs)
      ? `${ping.minMs.toFixed(1)} ms / ${ping.maxMs.toFixed(1)} ms`
      : 'N/A';

  const errors = Array.isArray(safeReport.errors) ? safeReport.errors : [];
  const hasDownloadError = errors.some((err) => err?.phase === 'download');
  const dl =
    safeReport.download && typeof safeReport.download === 'object'
      ? safeReport.download
      : null;
  let downloadCell = 'N/A';
  if (
    dl &&
    typeof dl.mbps === 'number' &&
    Number.isFinite(dl.mbps) &&
    typeof dl.durationMs === 'number' &&
    Number.isFinite(dl.durationMs)
  ) {
    downloadCell = `${dl.mbps.toFixed(2)} Mbps (${formatBytesHuman(dl.bytes)} in ${dl.durationMs.toFixed(1)} ms)`;
  } else if (hasDownloadError) {
    downloadCell = 'Failed (see errors below)';
  } else if (safeReport.mode === 'https-probe') {
    downloadCell = 'N/A (generic HTTPS probe)';
  }

  const meta =
    safeReport.meta && typeof safeReport.meta === 'object'
      ? safeReport.meta
      : null;
  let edgePopCell = 'N/A';
  if (meta?.colo) {
    const locParts = [meta.city, meta.country].filter(Boolean);
    edgePopCell =
      locParts.length > 0
        ? `${escapeMdCell(meta.colo)} (${escapeMdCell(locParts.join(', '))})`
        : escapeMdCell(meta.colo);
  }

  let protoCell = 'N/A';
  if (meta?.httpProtocol || meta?.tlsVersion) {
    protoCell = `${escapeMdCell(meta.httpProtocol || 'N/A')} / ${escapeMdCell(meta.tlsVersion || 'N/A')}`;
  }

  let asnCell = 'N/A';
  if (typeof meta?.asn === 'number' && Number.isFinite(meta.asn)) {
    asnCell = meta.asOrganization
      ? `AS${meta.asn} (${escapeMdCell(meta.asOrganization)})`
      : `AS${meta.asn}`;
  }

  const errorsCell =
    errors.length === 0 ? '0' : `${errors.length} (see details below)`;

  const lines = [
    `### Protocol Check Report — ${label}`,
    '',
    '| Metric | Value |',
    '| :--- | :--- |',
    `| Label | ${label} |`,
    `| Endpoint | \`${endpoint}\` |`,
    `| Mode | ${modeLabel} |`,
    `| Timestamp (UTC) | ${timestamp} |`,
    `| Ping Samples | ${pingSummary} |`,
    `| Median RTT | ${formatMs(ping.medianMs)} |`,
    `| Min / Max RTT | ${minMax} |`,
    `| Jitter (Mean Δ) | ${formatMs(ping.jitterMs)} |`,
    `| Download Throughput | ${downloadCell} |`,
    `| Edge PoP | ${edgePopCell} |`,
    `| HTTP / TLS | ${protoCell} |`,
    `| Edge ASN | ${asnCell} |`,
    `| Errors | ${errorsCell} |`,
  ];

  if (errors.length > 0) {
    lines.push('', '#### Errors & Timeouts', '');
    for (const err of errors) {
      const phase = escapeMdCell(err?.phase || 'unknown');
      const attempt =
        typeof err?.attempt === 'number' && Number.isFinite(err.attempt)
          ? ` #${err.attempt}`
          : '';
      const type = escapeMdCell(err?.type || 'error');
      const status =
        typeof err?.status === 'number' && Number.isFinite(err.status)
          ? ` (HTTP ${err.status})`
          : '';
      const msg = escapeMdCell(err?.message || 'Unknown error');
      lines.push(`- \`[${phase}${attempt}]\` **${type}**${status}: ${msg}`);
    }
  }

  lines.push(
    '',
    '> **Methodology & Scope Disclosure:** These measurements reflect a single client network, ISP route, exit node, and time window at the UTC timestamp above. Single-run measurements are not universal protocol rankings. See the [FreeGuard Protocol Benchmark Methodology](https://freeguardvpn.com/guides/protocol-benchmark/) and [Browser Speed Test](https://freeguardvpn.com/tools/speed-test/) for reproducible testing guidance.',
  );

  return `${lines.join('\n')}\n`;
}

export function formatUsage() {
  return [
    'FreeGuard Protocol Check — Zero-Dependency Reproducible Benchmark CLI (Node.js >= 18)',
    '',
    'Usage:',
    '  node check.mjs --endpoint <url> [options]',
    '',
    'Options:',
    '  --endpoint <url>     Target URL (https://..., or loopback http://127.0.0.1:<port>)',
    '                       Supports FreeGuard edge worker (/__meta + /__down) or any HTTPS URL.',
    `  --label <text>       Run label for comparison tables (default: "${DEFAULT_LABEL}")`,
    `  --pings <n>          Number of sequential RTT probes, ${MIN_PINGS}..${MAX_PINGS} (default: ${DEFAULT_PINGS}; 1st discarded when >= 2)`,
    `  --bytes <n>          Download bytes for /__down, ${MIN_BYTES}..${MAX_BYTES} (default: ${DEFAULT_BYTES}; 0 skips download)`,
    `  --timeout-ms <ms>    Per-request timeout covering headers + body drain, ${MIN_CLI_TIMEOUT_MS}..${MAX_TIMEOUT_MS} (default: ${DEFAULT_TIMEOUT_MS})`,
    `  --format <type>      Output format: markdown | json (default: ${DEFAULT_FORMAT})`,
    '  -h, --help           Show this usage guide and exit 0 without making network calls',
    '',
    'Examples:',
    '  node check.mjs --endpoint https://speed.freeguardvpn.com --label "AnyTLS"',
    '  node check.mjs --endpoint https://speed.freeguardvpn.com --label "Hysteria2" --bytes 2097152 --format json',
    '  node check.mjs --endpoint https://example.com --label "HTTPS Probe" --pings 6 --bytes 0',
    '',
    'Methodology: https://freeguardvpn.com/guides/protocol-benchmark/',
    'Browser Tool: https://freeguardvpn.com/tools/speed-test/',
    '',
  ].join('\n');
}

async function main(argv) {
  let options;
  try {
    options = parseCliArgs(argv);
  } catch (error) {
    process.stderr.write(
      `Error: ${error.message}\nRun with --help for usage.\n`,
    );
    process.exitCode = 1;
    return;
  }

  if (options.help || !options.endpoint) {
    process.stdout.write(formatUsage());
    process.exitCode = 0;
    return;
  }

  const report = await runBenchmarkSuite({
    endpoint: options.endpoint,
    label: options.label,
    pings: options.pings,
    bytes: options.bytes,
    timeoutMs: options.timeoutMs,
  });

  if (options.format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(formatMarkdownReport(report));
  }

  if (report.ping.succeeded === 0 && !report.download) {
    process.exitCode = 1;
  }
}

if (
  process.argv[1] &&
  pathToFileURL(process.argv[1]).href === import.meta.url
) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`Fatal error: ${error?.message || String(error)}\n`);
    process.exitCode = 1;
  });
}
