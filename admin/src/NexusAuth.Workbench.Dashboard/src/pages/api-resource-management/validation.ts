export const isValidAudience = (value: unknown) =>
  typeof value === 'string' && /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(value.trim());
