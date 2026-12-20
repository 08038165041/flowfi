import { describe, expect, it } from 'vitest';
import {
  addStroops,
  canonicalAssetKey,
  createContractAsset,
  createIssuedAsset,
  createNativeAsset,
  formatStroopsToDecimal,
  parseDecimalToStroops,
  subStroops,
} from '../src/primitives.js';

const ISSUER = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';
const CONTRACT = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4';

describe('typed amount and asset identity primitives', () => {
  it('parses, formats, and performs exact stroop arithmetic', () => {
    const a = parseDecimalToStroops('12.3456789');
    const b = parseDecimalToStroops('0.0000001');
    const sum = addStroops(a, b);
    expect(sum).toBe(123_456_790n);
    expect(formatStroopsToDecimal(sum)).toBe('12.345679');
    expect(formatStroopsToDecimal(subStroops(sum, b))).toBe('12.3456789');
  });

  it('rejects excess decimal places and underflow', () => {
    expect(() => parseDecimalToStroops('1.12345678')).toThrow(/exceeds 7/);
    expect(() => subStroops(parseDecimalToStroops('1'), parseDecimalToStroops('2'))).toThrow(
      /underflow/,
    );
  });

  it('validates and canonicalizes native, issued, and contract assets', () => {
    expect(canonicalAssetKey(createNativeAsset())).toBe('native:XLM');
    expect(canonicalAssetKey(createIssuedAsset('USDC', ISSUER))).toBe(`issued:USDC:${ISSUER}`);
    expect(canonicalAssetKey(createContractAsset(CONTRACT, 'USDC'))).toBe(`contract:${CONTRACT}`);
  });
});
