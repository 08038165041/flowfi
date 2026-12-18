import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  validateReproducibleBuildEnv,
  verifyWasmReproducibility,
} from './verify-wasm-reproducibility.mjs';

test('verifyWasmReproducibility succeeds for identical WASM binaries', () => {
  const dir = mkdtempSync(join(tmpdir(), 'flowfi-wasm-repro-'));
  try {
    const a = join(dir, 'build-a.wasm');
    const b = join(dir, 'build-b.wasm');
    const payload = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    writeFileSync(a, payload);
    writeFileSync(b, payload);

    const res = verifyWasmReproducibility(a, b);
    assert.equal(res.matched, true);
    assert.equal(res.artifactA.sha256, res.artifactB.sha256);
    assert.equal(res.artifactA.size, 8);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyWasmReproducibility flags non-deterministic WASM drift', () => {
  const dir = mkdtempSync(join(tmpdir(), 'flowfi-wasm-drift-'));
  try {
    const a = join(dir, 'build-a.wasm');
    const b = join(dir, 'build-b.wasm');
    writeFileSync(a, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01]));
    writeFileSync(b, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x02]));

    const res = verifyWasmReproducibility(a, b);
    assert.equal(res.matched, false);
    assert.notEqual(res.artifactA.sha256, res.artifactB.sha256);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('validateReproducibleBuildEnv checks required deterministic build flags', () => {
  const valid = validateReproducibleBuildEnv({
    RUST_TOOLCHAIN: '1.79.0',
    CARGO_INCREMENTAL: '0',
    SOURCE_DATE_EPOCH: '1700000000',
    RUSTFLAGS: '-C debuginfo=0 -C codegen-units=1',
  });
  assert.equal(valid.ok, true);
  assert.equal(valid.issues.length, 0);

  const invalid = validateReproducibleBuildEnv({
    CARGO_INCREMENTAL: '1',
    SOURCE_DATE_EPOCH: 'not-a-number',
  });
  assert.equal(invalid.ok, false);
  assert.ok(invalid.issues.length >= 3);
});
