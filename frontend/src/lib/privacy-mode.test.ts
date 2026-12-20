import { describe, expect, it } from "vitest";
import {
  DEFAULT_PRIVACY_MODE,
  loadPrivacyMode,
  maskBalanceValue,
  maskReferenceValue,
  maskStellarAddress,
  savePrivacyMode,
  type PrivacyModeConfig,
  type PrivacyStorageLike,
} from "./privacy-mode";

function createMemoryStorage(): PrivacyStorageLike {
  const store = new Map<string, string>();
  return {
    getItem: (key) => store.get(key) ?? null,
    setItem: (key, value) => {
      store.set(key, value);
    },
  };
}

describe("privacy-mode", () => {
  it("returns original values when privacy mode is disabled", () => {
    expect(maskBalanceValue("1,250.00 USDC", DEFAULT_PRIVACY_MODE, "USDC")).toBe("1,250.00 USDC");
    expect(maskReferenceValue("INV-2026-0091", DEFAULT_PRIVACY_MODE)).toBe("INV-2026-0091");
  });

  it("masks balances, references, and addresses when enabled", () => {
    const config: PrivacyModeConfig = {
      enabled: true,
      maskBalances: true,
      maskReferences: true,
      maskAddresses: true,
    };

    expect(maskBalanceValue("1,250.00 USDC", config, "USDC")).toBe("•••••• USDC");
    expect(maskReferenceValue("INV-2026-0091", config)).toBe("IN••••91");
    expect(
      maskStellarAddress("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", config),
    ).toBe("GAAA••••AWHF");
  });

  it("persists and reloads privacy mode safely", () => {
    const storage = createMemoryStorage();
    const updated: PrivacyModeConfig = {
      enabled: true,
      maskBalances: true,
      maskReferences: false,
      maskAddresses: true,
    };

    expect(savePrivacyMode(updated, storage)).toBe(true);
    expect(loadPrivacyMode(storage)).toEqual(updated);
  });

  it("falls back to defaults on corrupted storage payloads", () => {
    const storage: PrivacyStorageLike = {
      getItem: () => "{not-valid-json",
      setItem: () => {},
    };
    expect(loadPrivacyMode(storage)).toEqual(DEFAULT_PRIVACY_MODE);
  });
});
