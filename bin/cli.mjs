#!/usr/bin/env node
import {
  formatMarkdownReport,
  formatUsage,
  parseCliArgs,
  runBenchmarkSuite,
} from '../src/check.mjs';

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

main(process.argv.slice(2)).catch((error) => {
  process.stderr.write(`Fatal error: ${error?.message || String(error)}\n`);
  process.exitCode = 1;
});
