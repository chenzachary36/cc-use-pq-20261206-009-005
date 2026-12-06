export class Problem extends Error {
  constructor(status, code, detail = {}) {
    super(code);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function requireThat(ok, status, code, detail) {
  if (!ok) throw new Problem(status, code, detail);
}

export function object(value, required, optional = []) {
  requireThat(value && typeof value === 'object' && !Array.isArray(value), 422, 'OBJECT_REQUIRED');
  for (const k of required) {
    requireThat(Object.hasOwn(value, k), 422, 'FIELD_REQUIRED', { field: k });
  }
  for (const k of Object.keys(value)) {
    requireThat(required.includes(k) || optional.includes(k), 422, 'FIELD_UNKNOWN', { field: k });
  }
  return value;
}

export function token(value, label) {
  requireThat(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),
    422, 'IDENTIFIER_INVALID', { field: label });
  return value;
}

export function digest(value, label) {
  requireThat(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value),
    422, 'DIGEST_INVALID', { field: label });
  return value;
}

export function whole(value, label, min = 0, max = Number.MAX_SAFE_INTEGER) {
  requireThat(Number.isSafeInteger(value) && value >= min && value <= max,
    422, 'NUMBER_INVALID', { field: label });
  return value;
}

export function string(value, label, limit = 200) {
  requireThat(typeof value === 'string' && value.length > 0 && value.length <= limit &&
    value.trim() === value && !/[\u0000-\u001f\u007f]/u.test(value), 422, 'TEXT_INVALID', { field: label });
  return value;
}

export function enumeration(value, options, label) {
  requireThat(options.includes(value), 422, 'VALUE_INVALID', { field: label });
  return value;
}

export function sequence(value, label, minimum, maximum) {
  requireThat(Array.isArray(value) && value.length >= minimum && value.length <= maximum,
    422, 'ARRAY_INVALID', { field: label });
  return value;
}

export function distinct(values, label) {
  requireThat(new Set(values).size === values.length, 422, 'DUPLICATE_VALUE', { field: label });
  return values;
}

export function get(value, code) {
  requireThat(value !== undefined, 404, code);
  return value;
}
