/**
 * Request-scoped telemetry hooks with sensitive-field redaction.
 *
 * Ensures API credentials, authorization headers, cookies, and Stellar secret
 * keys (S...) are scrubbed before any observer hook receives request metadata.
 */

export const REDACTED_VALUE = '[REDACTED]';

const SENSITIVE_KEY_RE =
  /(authorization|api[-_]?key|secret|token|password|cookie|private[-_]?key|mnemonic|seed)/i;
const STELLAR_SECRET_RE = /\bS[A-Z2-7]{55}\b/g;

export interface TelemetryRequestContext {
  requestId: string;
  operation: string;
  method?: string;
  url?: string;
  metadata?: Record<string, unknown>;
}

export interface TelemetrySuccessEvent extends TelemetryRequestContext {
  durationMs: number;
  status?: number;
}

export interface TelemetryErrorEvent extends TelemetryRequestContext {
  durationMs: number;
  errorMessage: string;
}

export interface RequestTelemetryHooks {
  onStart?: (event: TelemetryRequestContext) => void;
  onSuccess?: (event: TelemetrySuccessEvent) => void;
  onError?: (event: TelemetryErrorEvent) => void;
}

function redactString(value: string): string {
  return value.replace(STELLAR_SECRET_RE, REDACTED_VALUE);
}

export function redactSensitiveData(value: unknown, depth = 0): unknown {
  if (depth > 8) return REDACTED_VALUE;
  if (typeof value === 'string') return redactString(value);
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveData(item, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = REDACTED_VALUE;
      } else {
        out[k] = redactSensitiveData(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

export async function withRequestTelemetry<T>(
  context: TelemetryRequestContext,
  hooks: RequestTelemetryHooks | undefined,
  fn: () => Promise<T>,
  now: () => number = () => Date.now(),
): Promise<T> {
  const safeContext: TelemetryRequestContext = {
    requestId: context.requestId,
    operation: context.operation,
    method: context.method,
    url: context.url ? redactString(context.url) : undefined,
    metadata: context.metadata
      ? (redactSensitiveData(context.metadata) as Record<string, unknown>)
      : undefined,
  };

  const startedAt = now();
  hooks?.onStart?.(safeContext);

  try {
    const result = await fn();
    const status =
      typeof result === 'object' &&
      result !== null &&
      typeof (result as { status?: unknown }).status === 'number'
        ? (result as { status: number }).status
        : undefined;
    hooks?.onSuccess?.({
      ...safeContext,
      durationMs: Math.max(0, now() - startedAt),
      status,
    });
    return result;
  } catch (err) {
    const rawMessage = err instanceof Error ? err.message : String(err);
    hooks?.onError?.({
      ...safeContext,
      durationMs: Math.max(0, now() - startedAt),
      errorMessage: redactString(rawMessage),
    });
    throw err;
  }
}
