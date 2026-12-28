import assert from 'node:assert/strict';
import test from 'node:test';
import { availablePage } from './paging.ts';

test('keeps the current page unless deletion leaves it past the end', () => {
  assert.equal(availablePage(2, 6, 6), 1);
  assert.equal(availablePage(2, 7, 6), 2);
  assert.equal(availablePage(1, 0, 6), 1);
  assert.equal(availablePage(3, 12, 6), 2);
});
