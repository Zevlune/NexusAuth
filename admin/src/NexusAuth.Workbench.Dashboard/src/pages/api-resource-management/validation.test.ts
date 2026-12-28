import assert from 'node:assert/strict';
import test from 'node:test';
import { isValidAudience } from './validation.ts';

test('audience is one OAuth scope token', () => {
  for (const value of ['orders.read', ' https://api.example.test/orders ', '!#[]~']) {
    assert.equal(isValidAudience(value), true, value);
  }
  for (const value of ['', ' ', 'orders read', '订单.read', 'orders\\read', 'orders"read', 'orders\nread', null]) {
    assert.equal(isValidAudience(value), false, String(value));
  }
});
