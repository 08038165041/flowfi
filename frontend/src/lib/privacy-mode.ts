/**
 * User-controlled privacy mode for redacting balances, stream rates,
 * addresses, and sensitive payment references in the UI.
 */

export interface PrivacyModeConfig {
  enabled: boolean;
  maskBalances: boolean;
  maskReferences: boolean;
  maskAddresses: boolean;
}

export interface PrivacyStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export const PRIVACY_MODE_STORAGE_KEY = "flowfi.privacy_mode.v1";

export const DEFAULT_PRIVACY_MODE: Readonly<PrivacyModeConfig> = Object.freeze({
  enabled: false,
  maskBalances: true,
  maskReferences: true,
  maskAddresses: false,
});

export function loadPrivacyMode(storage?: PrivacyStorageLike | null): PrivacyModeConfig {
  if (!storage) return { ...DEFAULT_PRIVACY_MODE };
  try {
    const raw = storage.getItem(PRIVACY_MODE_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_PRIVACY_MODE };
    const parsed = JSON.parse(raw) as Partial<PrivacyModeConfig>;
    return {
      enabled: typeof parsed.enabled === "boolean" ? parsed.enabled : DEFAULT_PRIVACY_MODE.enabled,
      maskBalances:
        typeof parsed.maskBalances === "boolean"
          ? parsed.maskBalances
          : DEFAULT_PRIVACY_MODE.maskBalances,
      maskReferences:
        typeof parsed.maskReferences === "boolean"
          ? parsed.maskReferences
          : DEFAULT_PRIVACY_MODE.maskReferences,
      maskAddresses:
        typeof parsed.maskAddresses === "boolean"
          ? parsed.maskAddresses
          : DEFAULT_PRIVACY_MODE.maskAddresses,
    };
  } catch {
    return { ...DEFAULT_PRIVACY_MODE };
  }
}

export function savePrivacyMode(
  config: PrivacyModeConfig,
  storage?: PrivacyStorageLike | null,
): boolean {
  if (!storage) return false;
  try {
    storage.setItem(PRIVACY_MODE_STORAGE_KEY, JSON.stringify(config));
    return true;
  } catch {
    return false;
  }
}

export function maskBalanceValue(
  formattedAmount: string,
  config: PrivacyModeConfig,
  assetSymbol?: string,
): string {
  if (!config.enabled || !config.maskBalances) return formattedAmount;
  return assetSymbol ? `•••••• ${assetSymbol}` : "••••••";
}

export function maskReferenceValue(
  reference: string,
  config: PrivacyModeConfig,
): string {
  if (!config.enabled || !config.maskReferences) return reference;
  const trimmed = reference.trim();
  if (!trimmed) return "";
  if (trimmed.length <= 4) return "••••";
  return `${trimmed.slice(0, 2)}••••${trimmed.slice(-2)}`;
}

export function maskStellarAddress(
  address: string,
  config: PrivacyModeConfig,
): string {
  if (!config.enabled || !config.maskAddresses) return address;
  const trimmed = address.trim();
  if (trimmed.length <= 8) return "••••••••";
  return `${trimmed.slice(0, 4)}••••${trimmed.slice(-4)}`;
}
