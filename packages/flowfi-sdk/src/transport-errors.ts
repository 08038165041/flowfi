/**
 * Stable transport error taxonomy across browser and Node.js runtimes.
 *
 * Normalizes heterogeneous Fetch API, AbortController, Node socket/DNS, and
 * HTTP status errors into machine-readable codes and retryability flags.
 */

export type TransportErrorCode =
  | 'NETWORK_UNREACHABLE'
  | 'TIMEOUT'
  | 'ABORTED'
  | 'RATE_LIMITED'
  | 'UPSTREAM_UNAVAILABLE'
  | 'CLIENT_ERROR'
  | 'INVALID_RESPONSE'
  | 'UNKNOWN_TRANSPORT_ERROR';

export type TransportRuntime = 'browser' | 'node' | 'unknown';

export interface FlowFiTransportErrorOptions {
  code: TransportErrorCode;
  message: string;
  retryable: boolean;
  status?: number;
  runtime?: TransportRuntime;
  cause?: unknown;
}

export class FlowFiTransportError extends Error {
  readonly code: TransportErrorCode;
  readonly retryable: boolean;
  readonly status?: number;
  readonly runtime: TransportRuntime;

  constructor(options: FlowFiTransportErrorOptions) {
    super(options.message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'FlowFiTransportError';
    this.code = options.code;
    this.retryable = options.retryable;
    this.status = options.status;
    this.runtime = options.runtime ?? detectTransportRuntime();
  }
}

function detectTransportRuntime(): TransportRuntime {
  if (typeof window !== 'undefined' && typeof document !== 'undefined') {
    return 'browser';
  }
  if (typeof process !== 'undefined' && typeof process.versions?.node === 'string') {
    return 'node';
  }
  return 'unknown';
}

const NODE_NETWORK_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
]);

const TIMEOUT_CODES = new Set(['ETIMEDOUT', 'ESOCKETTIMEDOUT', 'UND_ERR_HEADERS_TIMEOUT']);

export function classifyTransportError(
  error: unknown,
  runtime: TransportRuntime = detectTransportRuntime(),
): FlowFiTransportError {
  if (error instanceof FlowFiTransportError) {
    return error;
  }

  const errObj =
    typeof error === 'object' && error !== null
      ? (error as {
          name?: unknown;
          message?: unknown;
          status?: unknown;
          statusCode?: unknown;
          code?: unknown;
          cause?: { code?: unknown };
        })
      : undefined;

  const message =
    typeof errObj?.message === 'string' && errObj.message.length > 0
      ? errObj.message
      : String(error);
  const name = typeof errObj?.name === 'string' ? errObj.name : '';
  const rawCode =
    typeof errObj?.code === 'string'
      ? errObj.code
      : typeof errObj?.cause?.code === 'string'
        ? errObj.cause.code
        : '';
  const status =
    typeof errObj?.status === 'number'
      ? errObj.status
      : typeof errObj?.statusCode === 'number'
        ? errObj.statusCode
        : undefined;

  if (name === 'TimeoutError' || TIMEOUT_CODES.has(rawCode) || /timed?\s*out/i.test(message)) {
    return new FlowFiTransportError({
      code: 'TIMEOUT',
      message,
      retryable: true,
      runtime,
      cause: error,
    });
  }

  if (name === 'AbortError') {
    return new FlowFiTransportError({
      code: 'ABORTED',
      message,
      retryable: false,
      runtime,
      cause: error,
    });
  }

  if (status !== undefined) {
    if (status === 429) {
      return new FlowFiTransportError({
        code: 'RATE_LIMITED',
        message,
        retryable: true,
        status,
        runtime,
        cause: error,
      });
    }
    if (status >= 500 && status <= 599) {
      return new FlowFiTransportError({
        code: 'UPSTREAM_UNAVAILABLE',
        message,
        retryable: true,
        status,
        runtime,
        cause: error,
      });
    }
    if (status >= 400 && status <= 499) {
      return new FlowFiTransportError({
        code: 'CLIENT_ERROR',
        message,
        retryable: false,
        status,
        runtime,
        cause: error,
      });
    }
  }

  if (
    NODE_NETWORK_CODES.has(rawCode) ||
    error instanceof TypeError ||
    /failed to fetch|networkerror|load failed/i.test(message)
  ) {
    return new FlowFiTransportError({
      code: 'NETWORK_UNREACHABLE',
      message,
      retryable: true,
      runtime,
      cause: error,
    });
  }

  if (error instanceof SyntaxError) {
    return new FlowFiTransportError({
      code: 'INVALID_RESPONSE',
      message,
      retryable: false,
      runtime,
      cause: error,
    });
  }

  return new FlowFiTransportError({
    code: 'UNKNOWN_TRANSPORT_ERROR',
    message,
    retryable: false,
    runtime,
    cause: error,
  });
}
