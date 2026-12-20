/**
 * Explicit time-zone conflict review helpers for scheduled payments.
 *
 * Compares sender and recipient IANA time zones at a scheduled execution
 * instant so reviewers can spot calendar-day drift, DST transitions, and
 * off-hours execution before confirming a schedule.
 */

export type TimeZoneConflictCode =
  | "INVALID_TIMEZONE"
  | "CALENDAR_DAY_DRIFT"
  | "DST_TRANSITION_WINDOW"
  | "OFF_HOURS_RECIPIENT";

export type TimeZoneConflictSeverity = "blocker" | "warning" | "info";

export interface TimeZoneConflictItem {
  code: TimeZoneConflictCode;
  severity: TimeZoneConflictSeverity;
  message: string;
}

export interface LocalScheduleView {
  timeZone: string;
  isoDate: string;
  hour: number;
  minute: number;
  offsetMinutes: number;
  formatted: string;
}

export interface TimeZoneReviewInput {
  /** Scheduled execution instant as Unix epoch milliseconds. */
  scheduledAtMs: number;
  senderTimeZone: string;
  recipientTimeZone: string;
  /** Optional window (hours) around execution to check for DST offset changes. Defaults to 24. */
  dstWindowHours?: number;
  /** Inclusive recipient business-hour start (0-23). Defaults to 8. */
  businessHourStart?: number;
  /** Exclusive recipient business-hour end (1-24). Defaults to 18. */
  businessHourEnd?: number;
}

export interface TimeZoneConflictReview {
  hasConflicts: boolean;
  requiresAcknowledgement: boolean;
  senderView: LocalScheduleView | null;
  recipientView: LocalScheduleView | null;
  conflicts: TimeZoneConflictItem[];
}

export function isValidIanaTimeZone(timeZone: string): boolean {
  if (!timeZone || typeof timeZone !== "string") return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone });
    return true;
  } catch {
    return false;
  }
}

function extractLocalParts(timestampMs: number, timeZone: string): {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
} {
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
  const parts = formatter.formatToParts(new Date(timestampMs));
  const lookup = (type: Intl.DateTimeFormatPartTypes): number => {
    const found = parts.find((p) => p.type === type);
    return found ? Number(found.value) : 0;
  };
  return {
    year: lookup("year"),
    month: lookup("month"),
    day: lookup("day"),
    hour: lookup("hour") % 24,
    minute: lookup("minute"),
    second: lookup("second"),
  };
}

export function getOffsetMinutesAt(timestampMs: number, timeZone: string): number {
  const p = extractLocalParts(timestampMs, timeZone);
  const asUtcMs = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  const roundedOriginalMs = Math.floor(timestampMs / 1000) * 1000;
  return Math.round((asUtcMs - roundedOriginalMs) / 60_000);
}

function buildLocalView(timestampMs: number, timeZone: string): LocalScheduleView {
  const p = extractLocalParts(timestampMs, timeZone);
  const pad = (n: number): string => String(n).padStart(2, "0");
  const isoDate = `${p.year}-${pad(p.month)}-${pad(p.day)}`;
  const offsetMinutes = getOffsetMinutesAt(timestampMs, timeZone);
  const sign = offsetMinutes >= 0 ? "+" : "-";
  const absOffset = Math.abs(offsetMinutes);
  const offsetLabel = `UTC${sign}${pad(Math.floor(absOffset / 60))}:${pad(absOffset % 60)}`;
  return {
    timeZone,
    isoDate,
    hour: p.hour,
    minute: p.minute,
    offsetMinutes,
    formatted: `${isoDate} ${pad(p.hour)}:${pad(p.minute)} (${offsetLabel})`,
  };
}

function hasDstShiftInWindow(timestampMs: number, timeZone: string, windowHours: number): boolean {
  const deltaMs = Math.max(1, windowHours) * 3_600_000;
  const beforeOffset = getOffsetMinutesAt(timestampMs - deltaMs, timeZone);
  const atOffset = getOffsetMinutesAt(timestampMs, timeZone);
  const afterOffset = getOffsetMinutesAt(timestampMs + deltaMs, timeZone);
  return beforeOffset !== atOffset || atOffset !== afterOffset;
}

export function reviewScheduleTimeZones(input: TimeZoneReviewInput): TimeZoneConflictReview {
  const conflicts: TimeZoneConflictItem[] = [];
  const dstWindowHours = input.dstWindowHours ?? 24;
  const businessStart = input.businessHourStart ?? 8;
  const businessEnd = input.businessHourEnd ?? 18;

  const senderValid = isValidIanaTimeZone(input.senderTimeZone);
  const recipientValid = isValidIanaTimeZone(input.recipientTimeZone);

  if (!senderValid) {
    conflicts.push({
      code: "INVALID_TIMEZONE",
      severity: "blocker",
      message: `Sender time zone "${input.senderTimeZone}" is not a valid IANA time zone.`,
    });
  }
  if (!recipientValid) {
    conflicts.push({
      code: "INVALID_TIMEZONE",
      severity: "blocker",
      message: `Recipient time zone "${input.recipientTimeZone}" is not a valid IANA time zone.`,
    });
  }

  if (!senderValid || !recipientValid) {
    return {
      hasConflicts: true,
      requiresAcknowledgement: true,
      senderView: senderValid ? buildLocalView(input.scheduledAtMs, input.senderTimeZone) : null,
      recipientView: recipientValid
        ? buildLocalView(input.scheduledAtMs, input.recipientTimeZone)
        : null,
      conflicts,
    };
  }

  const senderView = buildLocalView(input.scheduledAtMs, input.senderTimeZone);
  const recipientView = buildLocalView(input.scheduledAtMs, input.recipientTimeZone);

  if (senderView.isoDate !== recipientView.isoDate) {
    conflicts.push({
      code: "CALENDAR_DAY_DRIFT",
      severity: "warning",
      message: `Scheduled date falls on ${senderView.isoDate} for sender (${senderView.timeZone}) but ${recipientView.isoDate} for recipient (${recipientView.timeZone}).`,
    });
  }

  if (
    hasDstShiftInWindow(input.scheduledAtMs, input.senderTimeZone, dstWindowHours) ||
    hasDstShiftInWindow(input.scheduledAtMs, input.recipientTimeZone, dstWindowHours)
  ) {
    conflicts.push({
      code: "DST_TRANSITION_WINDOW",
      severity: "warning",
      message: `A daylight saving time offset change occurs within ${dstWindowHours}h of the scheduled execution.`,
    });
  }

  if (recipientView.hour < businessStart || recipientView.hour >= businessEnd) {
    conflicts.push({
      code: "OFF_HOURS_RECIPIENT",
      severity: "info",
      message: `Execution occurs at ${String(recipientView.hour).padStart(2, "0")}:${String(recipientView.minute).padStart(2, "0")} in recipient time zone (${recipientView.timeZone}), outside ${businessStart}:00-${businessEnd}:00.`,
    });
  }

  const requiresAcknowledgement = conflicts.some(
    (item) => item.severity === "blocker" || item.severity === "warning",
  );

  return {
    hasConflicts: conflicts.length > 0,
    requiresAcknowledgement,
    senderView,
    recipientView,
    conflicts,
  };
}
