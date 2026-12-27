import assert from 'node:assert/strict';
import test from 'node:test';
import { createMemoryRouter } from 'react-router-dom';
import { getLoginRequestPath, getSafeRedirectPath } from './redirect.ts';

test('rejects unsafe redirect paths without decoding them a second time', () => {
  const invalid = [null, undefined, '', 'https://attacker.invalid/', '//attacker.invalid/',
    '/\\attacker.invalid/', '/%5cattacker.invalid/', '/%255cattacker.invalid/',
    '/%2fattacker.invalid/', '/%252fattacker.invalid/', '/path\n/other', '/path\t/other',
    '/path%0aother', '/path%250dother', '/path%7fother'];
  for (const value of invalid) assert.equal(getSafeRedirectPath(value), null, String(value));
});

test('preserves legitimate path, query and fragment', () => {
  for (const value of ['/', '/users/42?view=detail#history', '/search?q=100%25&next=%2Fusers#top']) {
    const search = new URLSearchParams({ redirect: value });
    assert.equal(getSafeRedirectPath(search.get('redirect')), value);
  }
});

test('rejects attack variants after the query parameter is decoded once', () => {
  for (const query of ['redirect=%2F%2Fattacker.invalid', 'redirect=%2F%5Cattacker.invalid',
    'redirect=%2F%252fattacker.invalid', 'redirect=%2F%25255cattacker.invalid',
    'redirect=%2Fpath%0aother']) {
    assert.equal(getSafeRedirectPath(new URLSearchParams(query).get('redirect')), null, query);
  }
});

test('the actual router destination remains on the original origin', async () => {
  const origin = 'https://dashboard.invalid';
  const router = createMemoryRouter([{ path: '*', element: null }], { initialEntries: ['/login'] });
  for (const candidate of ['//attacker.invalid/x', '/\\attacker.invalid/x', '/%2fattacker.invalid/x',
    '/users/42?view=detail#history']) {
    const encoded = new URLSearchParams({ redirect: candidate });
    const target = getSafeRedirectPath(encoded.get('redirect')) ?? '/dashboard';
    await router.navigate(target, { replace: true });
    const { pathname, search, hash } = router.state.location;
    assert.equal(new URL(`${pathname}${search}${hash}`, origin).origin, origin);
    if (candidate.startsWith('/users/')) assert.equal(`${pathname}${search}${hash}`, candidate);
  }
  router.dispose();
});

test('login request preserves safe path, query and fragment and omits unsafe targets', () => {
  const target = '/oauth/client-management?page=2&filter=active#list';
  const request = new URL(getLoginRequestPath(target), 'https://dashboard.invalid');
  assert.equal(request.pathname, '/auth/login');
  assert.equal(request.searchParams.get('returnUrl'), target);
  for (const value of [null, '', '//attacker.invalid/', '/%255cattacker.invalid/']) {
    assert.equal(getLoginRequestPath(value), '/auth/login');
  }
});
