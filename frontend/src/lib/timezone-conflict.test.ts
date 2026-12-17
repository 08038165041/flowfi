import { describe, expect, it } from "vitest";
import { isValidIanaTimeZone, reviewScheduleTimeZones } from "./timezone-conflict";

describe("reviewScheduleTimeZones", () => {
  it("validates IANA time zone identifiers", () => {
    expect(isValidIanaTimeZone("UTC")).toBe(true);
    expect(isValidIanaTimeZone("America/New_York")).toBe(true);
    expect(isValidIanaTimeZone("Not/A_Zone")).toBe(false);
  });

  it("reports no conflicts when sender and recipient share same date and business hours", () => {
    const scheduledAtMs = Date.UTC(2026, 5, 15, 14, 0, 0);
    const result = reviewScheduleTimeZones({
      scheduledAtMs,
      senderTimeZone: "UTC",
      recipientTimeZone: "Europe/London",
    });

    expect(result.hasConflicts).toBe(false);
    expect(result.requiresAcknowledgement).toBe(false);
    expect(result.senderView?.isoDate).toBe("2026-06-15");
    expect(result.recipientView?.isoDate).toBe("2026-06-15");
  });

  it("flags calendar-day drift across far-apart time zones", () => {
    const scheduledAtMs = Date.UTC(2026, 5, 15, 22, 30, 0);
    const result = reviewScheduleTimeZones({
      scheduledAtMs,
      senderTimeZone: "America/Los_Angeles",
      recipientTimeZone: "Asia/Tokyo",
    });

    expect(result.hasConflicts).toBe(true);
    expect(result.requiresAcknowledgement).toBe(true);
    expect(result.conflicts.some((c) => c.code === "CALENDAR_DAY_DRIFT")).toBe(true);
    expect(result.senderView?.isoDate).toBe("2026-06-15");
    expect(result.recipientView?.isoDate).toBe("2026-06-16");
  });

  it("flags DST transition windows near spring-forward", () => {
    // 2026 US DST spring-forward is Sunday March 8, 2026 at 07:00 UTC.
    const scheduledAtMs = Date.UTC(2026, 2, 8, 12, 0, 0);
    const result = reviewScheduleTimeZones({
      scheduledAtMs,
      senderTimeZone: "America/New_York",
      recipientTimeZone: "UTC",
    });

    expect(result.conflicts.some((c) => c.code === "DST_TRANSITION_WINDOW")).toBe(true);
    expect(result.requiresAcknowledgement).toBe(true);
  });

  it("blocks invalid time zones cleanly", () => {
    const result = reviewScheduleTimeZones({
      scheduledAtMs: Date.UTC(2026, 5, 15, 12, 0, 0),
      senderTimeZone: "Invalid/Zone",
      recipientTimeZone: "UTC",
    });

    expect(result.hasConflicts).toBe(true);
    expect(result.requiresAcknowledgement).toBe(true);
    expect(result.conflicts[0]?.code).toBe("INVALID_TIMEZONE");
    expect(result.conflicts[0]?.severity).toBe("blocker");
  });
});
