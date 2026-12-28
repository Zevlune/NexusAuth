export const createLatestRequest = () => {
  let sequence = 0;
  return {
    start: () => {
      const request = ++sequence;
      return () => request === sequence;
    },
    invalidate: () => { sequence += 1; },
  };
};
