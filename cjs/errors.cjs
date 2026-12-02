// Structured, stable errors. No internal frames or credentials are exposed.
const MAX_INPUT_DISPLAY = 240;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;

function safeString(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  try {
    return String(value);
  } catch {
    return '<unprintable>';
  }
}

function isAsciiAlpha(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isSchemeChar(code) {
  return isAsciiAlpha(code)
    || (code >= 48 && code <= 57)
    || code === 43
    || code === 45
    || code === 46;
}

function hasSchemeBefore(text, separator) {
  for (let index = separator - 1; index >= 0 && isSchemeChar(text.charCodeAt(index)); index -= 1) {
    if (isAsciiAlpha(text.charCodeAt(index))) return true;
  }
  return false;
}

function redactCredentials(text) {
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const separator = text.indexOf('://', searchFrom);
    if (separator === -1) return text;
    if (hasSchemeBefore(text, separator)) {
      const authorityStart = separator + 3;
      let end = authorityStart;
      let lastAt = -1;
      while (end < text.length && text[end] !== '/' && text[end] !== '?' && text[end] !== '#') {
        if (text[end] === '@') lastAt = end;
        end += 1;
      }
      if (lastAt !== -1) return `${text.slice(0, authorityStart)}[redacted]@${text.slice(lastAt + 1)}`;
    }
    searchFrom = separator + 3;
  }
  return text;
}

function redactInput(value) {
  let text = safeString(value).replace(CONTROL_RE, '?');
  text = redactCredentials(text);
  if (text.length > MAX_INPUT_DISPLAY) text = `${text.slice(0, MAX_INPUT_DISPLAY)}...[truncated]`;
  return text;
}

const ERROR_CODES = Object.freeze({
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
  INVALID_BODY: 'INVALID_BODY',
  INVALID_SECRET: 'INVALID_SECRET',
  MISSING_HEADER: 'MISSING_HEADER',
  INVALID_HEADER: 'INVALID_HEADER',
  INVALID_SIGNATURE: 'INVALID_SIGNATURE',
  SIGNATURE_MISMATCH: 'SIGNATURE_MISMATCH',
  TIMESTAMP_MISSING: 'TIMESTAMP_MISSING',
  TIMESTAMP_INVALID: 'TIMESTAMP_INVALID',
  TIMESTAMP_OUT_OF_TOLERANCE: 'TIMESTAMP_OUT_OF_TOLERANCE',
  REPLAYED_DELIVERY: 'REPLAYED_DELIVERY',
  UNKNOWN_PROVIDER: 'UNKNOWN_PROVIDER',
  SSRF_REJECTED: 'SSRF_REJECTED',
});

class WebhookCageError extends Error {
  constructor(code, reason, details) {
    const message = safeString(reason) || 'webhook rejected';
    super(message);
    this.name = 'WebhookCageError';
    this.code = safeString(code) || 'INVALID_ARGUMENT';
    this.reason = message;
    this.details = details && typeof details === 'object' ? Object.freeze({ ...details }) : undefined;
    this.stack = `WebhookCageError [${this.code}]: ${this.reason}`;
  }

  toJSON() {
    return { name: this.name, code: this.code, message: this.reason, details: this.details };
  }
}

function fail(code, reason, input) {
  return { ok: false, code, detail: reason, input: redactInput(input) };
}

function guardError(code, reason, input) {
  return new WebhookCageError(code, reason, { input: redactInput(input) });
}

function invariant(condition, code, reason) {
  if (!condition) throw new WebhookCageError(code, reason);
}

exports.redactInput = redactInput;
exports.ERROR_CODES = ERROR_CODES;
exports.WebhookCageError = WebhookCageError;
exports.fail = fail;
exports.guardError = guardError;
exports.invariant = invariant;
