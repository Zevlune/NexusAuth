export const availablePage = (current: number, total: number, pageSize: number) =>
  Math.min(current, Math.max(1, Math.ceil(total / pageSize)));
