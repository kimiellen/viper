#!/usr/bin/env node
// spawn `viper-cli get <ref>` and write the secret byte-exact to stdout.
// Usage: node get.mjs <bookmark-id>/<record-name>
import { spawnSync } from 'node:child_process';

const ref = process.argv[2];
if (!ref) {
  console.error('usage: node get.mjs <bookmark-id>/<record-name>');
  process.exit(2);
}
const r = spawnSync('viper-cli', ['get', ref], {
  env: { ...process.env, VIPER_CLIENT_NAME: 'example-node' },
  encoding: 'buffer',
});
if (r.error) {
  console.error(`cannot spawn viper-cli: ${r.error.message}`);
  process.exit(1);
}
if (r.status !== 0) {
  process.stderr.write(r.stderr);
  process.exit(r.status ?? 1);
}
process.stdout.write(r.stdout); // secret verbatim, byte-exact (ADR-0004: no cli-added newline)
