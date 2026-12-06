import { distinct, enumeration, object, requireThat, sequence, string, token, whole } from './errors.js';

export const purposes = ['repair', 'parts', 'warranty'];
export const regions = ['eu-west', 'eu-central', 'asia'];
const validators = {
  model: value => token(value, 'model'),
  part: value => token(value, 'part'),
  quantity: value => whole(value, 'quantity', 1, 1000),
  fault: value => enumeration(value, ['cosmetic', 'wear', 'fit', 'unknown'], 'fault'),
  mileageBand: value => enumeration(value, ['under-1000','1000-10000','over-10000'], 'mileageBand'),
  purchaseMonth: value => {
    requireThat(typeof value === 'string' && /^20\d{2}-(0[1-9]|1[0-2])$/.test(value),
      422, 'MONTH_INVALID');
    return value;
  },
  customerRef: value => token(value, 'customerRef'),
  shopNote: value => string(value, 'shopNote', 300)
};
const allowed = {
  repair: ['model', 'fault', 'mileageBand', 'shopNote'],
  parts: ['model','part','quantity'],
  warranty: ['model','fault','mileageBand','purchaseMonth','customerRef','shopNote']
};
const needed = {
  repair: ['model','fault'],
  parts: ['model','part','quantity'],
  warranty: ['model','purchaseMonth']
};

export const fieldNames = Object.keys(validators);

export function fieldsForPurpose(purpose, fields) {
  enumeration(purpose, purposes, 'purpose');
  sequence(fields, 'fields', 1, fieldNames.length);
  distinct(fields, 'fields');
  for (const field of fields) enumeration(field, allowed[purpose], 'field');
  requireThat(needed[purpose].every(field => fields.includes(field)),
    422, 'REQUIRED_PURPOSE_FIELDS_MISSING');
  return [...fields].sort();
}

export function parseRecord(value) {
  object(value, [], fieldNames);
  requireThat(Object.keys(value).length > 0, 422, 'RECORD_EMPTY');
  const validated = {};
  for (const field of fieldNames) {
    if (Object.hasOwn(value,field)) validated[field] = validators[field](value[field]);
  }
  return validated;
}

export function projectRecord(record, purpose, fields) {
  const permitted = fieldsForPurpose(purpose, fields);
  requireThat(needed[purpose].every(field=>Object.hasOwn(record,field)),422,'REQUIRED_RECORD_FIELDS_MISSING');
  const payload = {};
  const withheld = [];
  for (const [field,value] of Object.entries(record)) {
    if (permitted.includes(field)) payload[field] = value;
    else withheld.push(field);
  }
  return { payload, fields: Object.keys(payload).sort(), withheld: withheld.sort() };
}
