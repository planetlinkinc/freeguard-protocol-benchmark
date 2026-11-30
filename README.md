# freeguard-protocol-benchmark

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10B981.svg)](#)

Zero-dependency CLI and reference Cloudflare Edge Worker for **reproducible VPN protocol verification** (AnyTLS, Hysteria2, Trojan, WireGuard, or direct ISP baseline) directly on your own network.

- **Interactive Browser Tool**: [FreeGuard Edge Speed & Latency Test](https://freeguardvpn.com/tools/speed-test/)
- **Full Methodology & Architecture Guide**: [AnyTLS vs Hysteria2 vs Trojan Benchmark Guide](https://freeguardvpn.com/guides/protocol-benchmark/)

---

## Why This Exists

Static "fastest VPN" charts break down immediately on real residential and restricted networks because ISP UDP throttling, evening congestion, and TLS inspection vary by city and hour. This tool lets anyone run the exact same transparent test across protocols and share **IP-redacted Markdown or JSON reports**.

## Quick Start (`npx`, zero install)

```bash
# Print usage without making any network requests
npx freeguard-protocol-benchmark --help

# Benchmark against FreeGuard's Edge Worker (Edge Worker mode: /__meta + /__down)
npx freeguard-protocol-benchmark \
  --endpoint https://speed.freeguardvpn.com \
  --label "AnyTLS (TCP 443)" \
  --pings 6 \
  --bytes 1048576 \
  --format markdown

# Benchmark any public HTTPS URL (generic HTTPS probe mode)
npx freeguard-protocol-benchmark \
  --endpoint https://example.com \
  --label "Baseline HTTPS" \
  --pings 6 \
  --bytes 0 \
  --format json
```

## Honesty & Privacy Guarantees

- **Discards warm-up RTT**: Drops the 1st cold TCP/TLS sample whenever `>= 2` valid samples exist.
- **Strict timeouts**: Enforces `AbortController` timeouts across both headers and stream body drain.
- **Zero IP leakage**: Explicitly strips `clientIp` before emitting Markdown or JSON reports.
- **SSRF guards**: Rejects private RFC1918, CGNAT, link-local, and cloud metadata endpoints (while allowing local `127.0.0.1` test fixtures).
- **Self-hostable Edge Worker**: Includes the exact zero-dependency Cloudflare Worker in `./worker/index.js` (`/__meta`, `/__down`, `/__up`).

## Run Tests

```bash
npm test
```

## License

MIT © PlanetLink Inc.
