import assert from 'node:assert/strict';
import test from 'node:test';
import { createLatestRequest } from './latest-request.ts';

test('only the latest request can update state after late success or failure', async () => {
  const latest = createLatestRequest();
  const state = { data: '', error: '', loading: false, summary: '' };
  let finishFirst!: (value: string) => void;
  let rejectSecond!: (reason: Error) => void;
  const first = new Promise<string>((resolve) => { finishFirst = resolve; });
  const second = new Promise<string>((_, reject) => { rejectSecond = reject; });

  const run = async (promise: Promise<string>) => {
    const isCurrent = latest.start();
    state.loading = true;
    try {
      const value = await promise;
      if (isCurrent()) state.data = value;
    } catch {
      if (isCurrent()) state.error = 'failed';
    } finally {
      if (isCurrent()) state.loading = false;
    }
  };

  const firstRun = run(first);
  const secondRun = run(second);
  finishFirst('stale');
  await firstRun;
  assert.deepEqual(state, { data: '', error: '', loading: true, summary: '' });

  await run(Promise.resolve('current'));
  rejectSecond(new Error('late failure'));
  await secondRun;
  assert.deepEqual(state, { data: 'current', error: '', loading: false, summary: '' });

  const isCurrent = latest.start();
  latest.invalidate();
  if (isCurrent()) state.summary = 'stale';
  assert.equal(state.summary, '');
});
