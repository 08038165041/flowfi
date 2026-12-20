/**
 * Exact typed amount (stroops) and Stellar asset identity primitives.
 *
 * Uses `bigint` for exact base-unit arithmetic (7 decimal places on Stellar)
 * to eliminate IEEE-754 floating-point precision loss.
 */

export const STROOPS_PER_UNIT = 10_000_000n;
const DECIMALS = 7;

export type StroopAmount = bigint & { readonly __brand: 'StroopAmount' };

export interface NativeAssetIdentity {
  readonly kind: 'native';
  readonly code: 'XLM';
}

export interface IssuedAssetIdentity {
  readonly kind: 'issued';
  readonly code: string;
  readonly issuer: string;
}

export interface ContractAssetIdentity {
  readonly kind: 'contract';
  readonly contractId: string;
  readonly symbol?: string;
}

export type AssetIdentity =
  | NativeAssetIdentity
  | IssuedAssetIdentity
  | ContractAssetIdentity;

const ASSET_CODE_RE = /^[A-Za-z0-9]{1,12}$/;
const G_ADDRESS_RE = /^G[A-Z2-7]{55}$/;
const C_ADDRESS_RE = /^C[A-Z2-7]{55}$/;

export function parseDecimalToStroops(decimalInput: string): StroopAmount {
  const trimmed = decimalInput.trim();
  if (!/^\d+(\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid non-negative decimal amount: "${decimalInput}"`);
  }
  const parts = trimmed.split('.');
  const wholePart = parts[0] ?? '0';
  const fracPart = parts[1] ?? '';
  if (fracPart.length > DECIMALS) {
    throw new Error(`Amount "${decimalInput}" exceeds ${DECIMALS} decimal places`);
  }
  const paddedFrac = fracPart.padEnd(DECIMALS, '0');
  const raw = BigInt(wholePart) * STROOPS_PER_UNIT + BigInt(paddedFrac);
  return raw as StroopAmount;
}

export function formatStroopsToDecimal(amount: StroopAmount | bigint): string {
  if (amount < 0n) {
    throw new Error('StroopAmount cannot be negative');
  }
  const whole = amount / STROOPS_PER_UNIT;
  const frac = (amount % STROOPS_PER_UNIT).toString().padStart(DECIMALS, '0').replace(/0+$/, '');
  return frac.length > 0 ? `${whole.toString()}.${frac}` : whole.toString();
}

export function addStroops(a: StroopAmount, b: StroopAmount): StroopAmount {
  return (a + b) as StroopAmount;
}

export function subStroops(a: StroopAmount, b: StroopAmount): StroopAmount {
  if (b > a) {
    throw new Error('StroopAmount subtraction underflow');
  }
  return (a - b) as StroopAmount;
}

export function createNativeAsset(): NativeAssetIdentity {
  return Object.freeze({ kind: 'native', code: 'XLM' });
}

export function createIssuedAsset(code: string, issuer: string): IssuedAssetIdentity {
  if (!ASSET_CODE_RE.test(code)) {
    throw new Error(`Invalid Stellar asset code: "${code}"`);
  }
  if (!G_ADDRESS_RE.test(issuer)) {
    throw new Error(`Invalid Stellar issuer address: "${issuer}"`);
  }
  return Object.freeze({ kind: 'issued', code, issuer });
}

export function createContractAsset(contractId: string, symbol?: string): ContractAssetIdentity {
  if (!C_ADDRESS_RE.test(contractId)) {
    throw new Error(`Invalid Soroban contract asset ID: "${contractId}"`);
  }
  return Object.freeze(
    symbol ? { kind: 'contract', contractId, symbol } : { kind: 'contract', contractId },
  );
}

export function canonicalAssetKey(asset: AssetIdentity): string {
  switch (asset.kind) {
    case 'native':
      return 'native:XLM';
    case 'issued':
      return `issued:${asset.code}:${asset.issuer}`;
    case 'contract':
      return `contract:${asset.contractId}`;
  }
}
