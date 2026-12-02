// SPDX-License-Identifier: Apache-2.0

/**
 * Minimal JSON Schema subset validator: type, properties, required,
 * additionalProperties:false, enum, minimum, maximum, minLength, maxLength,
 * pattern, items, and format "date" (real calendar date, YYYY-MM-DD).
 * @param {any} schema
 * @param {any} value
 * @param {string} [path]
 * @returns {string[]} list of error messages (empty when valid)
 */
export function validate(schema, value, path = '$') {
  const errors = [];
  const t = schema.type;
  if (t === 'object') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return [`${path}: expected object`];
    const props = schema.properties ?? {};
    for (const r of schema.required ?? []) {
      if (!Object.hasOwn(value, r)) errors.push(`${path}.${r}: required`);
    }
    for (const k of Object.keys(value)) {
      if (!Object.hasOwn(props, k)) {
        if (schema.additionalProperties === false) errors.push(`${path}.${k}: unknown property`);
        continue;
      }
      errors.push(...validate(props[k], value[k], `${path}.${k}`));
    }
    return errors;
  }
  if (t === 'array') {
    if (!Array.isArray(value)) return [`${path}: expected array`];
    if (schema.maxItems !== undefined && value.length > schema.maxItems) errors.push(`${path}: too many items`);
    if (schema.items) value.forEach((v, i) => errors.push(...validate(schema.items, v, `${path}[${i}]`)));
    return errors;
  }
  if (t === 'string') {
    if (typeof value !== 'string') return [`${path}: expected string`];
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${path}: too short`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) errors.push(`${path}: too long`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: does not match pattern`);
    if (schema.format === 'date' && !isRealDate(value)) errors.push(`${path}: not a valid date`);
  } else if (t === 'integer') {
    if (!Number.isSafeInteger(value)) return [`${path}: expected integer`];
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${path}: below minimum`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${path}: above maximum`);
  } else if (t === 'boolean') {
    if (typeof value !== 'boolean') return [`${path}: expected boolean`];
  }
  if (schema.enum && !schema.enum.includes(value)) errors.push(`${path}: not in enum`);
  return errors;
}

/** @param {string} s */
export function isRealDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}
