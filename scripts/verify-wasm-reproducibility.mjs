#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REQUIRED_BUILD_ENV = Object.freeze({
  CARGO_INCREMENTAL: '0',
});

/**
 * Compute the lowercase hex SHA-256 digest of a file on disk.
 * @param {string} filePath
 * @returns {string}
 */
export function sha256File(filePath) {
  const bytes = readFileSync(filePath);
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Validate that pinned reproducible-build environment variables are set.
 * @param {Record<string, string | undefined>} env
 * @returns {{ ok: boolean, issues: string[] }}
 */
export function validateReproducibleBuildEnv(env = process.env) {
  const issues = [];
  if (!env.RUST_TOOLCHAIN || !env.RUST_TOOLCHAIN.trim()) {
    issues.push('RUST_TOOLCHAIN must be pinned to an explicit toolchain version.');
  }
  if (env.CARGO_INCREMENTAL !== '0') {
    issues.push('CARGO_INCREMENTAL must be set to "0" for deterministic WASM output.');
  }
  if (!env.SOURCE_DATE_EPOCH || !/^[0-9]+$/.test(env.SOURCE_DATE_EPOCH)) {
    issues.push('SOURCE_DATE_EPOCH must be a numeric Unix timestamp.');
  }
  if (!env.RUSTFLAGS || !env.RUSTFLAGS.includes('codegen-units=1')) {
    issues.push('RUSTFLAGS must include "codegen-units=1" for deterministic codegen.');
  }
  return { ok: issues.length === 0, issues };
}

/**
 * Compare two independently produced WASM artifacts for bit-for-bit parity.
 * @param {string} artifactA
 * @param {string} artifactB
 */
export function verifyWasmReproducibility(artifactA, artifactB) {
  const pathA = resolve(artifactA);
  const pathB = resolve(artifactB);
  const sizeA = statSync(pathA).size;
  const sizeB = statSync(pathB).size;
  const shaA = sha256File(pathA);
  const shaB = sha256File(pathB);

  const matched = sizeA === sizeB && shaA === shaB;
  return {
    matched,
    artifactA: { path: pathA, size: sizeA, sha256: shaA },
    artifactB: { path: pathB, size: sizeB, sha256: shaB },
    reason: matched
      ? 'Independent WASM builds are bit-for-bit identical.'
      : `Digest mismatch: ${shaA} !== ${shaB} (sizes: ${sizeA} vs ${sizeB})`,
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const [, , artifactA, artifactB] = process.argv;
  if (!artifactA || !artifactB) {
    console.error('Usage: node scripts/verify-wasm-reproducibility.mjs <wasm-a> <wasm-b>');
    process.exit(2);
  }
  const result = verifyWasmReproducibility(artifactA, artifactB);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.matched ? 0 : 1);
}
