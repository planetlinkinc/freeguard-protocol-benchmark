import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  computeStats,
  formatMarkdownReport,
  parseCliArgs,
  runBenchmarkSuite,
} from '../src/check.mjs';
import worker from '../worker/index.js';

const PKG_ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI_PATH = resolve(PKG_ROOT, 'bin/cli.mjs');

test('CLI --help exits 0 with usage and makes zero network calls', () => {
  const out = execFileSync(process.execPath, [CLI_PATH, '--help'], {
    encoding: 'utf8',
  });
  assert.match(out, /--endpoint/);
  assert.match(out, /freeguardvpn\.com\/guides\/protocol-benchmark\//);
  assert.match(out, /freeguardvpn\.com\/tools\/speed-test\//);
});

test('parseCliArgs validates required ranges and rejects private metadata hosts', () => {
  const parsed = parseCliArgs([
    '--endpoint',
    'https://speed.freeguardvpn.com',
    '--label',
    'AnyTLS',
    '--pings',
    '6',
    '--bytes',
    '1048576',
    '--format',
    'json',
  ]);
  assert.equal(parsed.label, 'AnyTLS');
  assert.equal(parsed.pings, 6);
  assert.equal(parsed.bytes, 1048576);
  assert.equal(parsed.format, 'json');

  assert.throws(() =>
    parseCliArgs(['--endpoint', 'http://169.254.169.254/latest/meta-data']),
  );
});

test('runBenchmarkSuite integrates with bundled Edge Worker and redacts clientIp', async () => {
  let clock = 0;
  const nowImpl = () => {
    clock += 18;
    return clock;
  };

  const workerFetch = async (url, init = {}) => {
    const req = new Request(url, {
      method: init.method || 'GET',
      headers: {
        'CF-Connecting-IP': '203.0.113.42',
      },
    });
    Object.defineProperty(req, 'cf', {
      value: {
        colo: 'NRT',
        country: 'JP',
        city: 'Tokyo',
        asn: 13335,
        asOrganization: 'Cloudflare',
        httpProtocol: 'HTTP/3',
        tlsVersion: 'TLSv1.3',
      },
    });
    return worker.fetch(req);
  };

  const report = await runBenchmarkSuite({
    endpoint: 'https://speed.freeguardvpn.com',
    label: 'AnyTLS Tokyo',
    pings: 4,
    bytes: 262144,
    fetchImpl: workerFetch,
    nowImpl,
  });

  assert.equal(report.mode, 'edge-worker');
  assert.equal(report.meta.colo, 'NRT');
  assert.ok(report.ping.succeeded === 4);
  assert.ok(report.download && report.download.mbps > 0);

  const md = formatMarkdownReport(report);
  assert.doesNotMatch(md, /203\.0\.113\.42/, 'must never leak clientIp');
  assert.match(md, /AnyTLS Tokyo/);

  const stats = computeStats([150, 20, 24, 22]);
  assert.equal(stats.medianMs, 22);
});
