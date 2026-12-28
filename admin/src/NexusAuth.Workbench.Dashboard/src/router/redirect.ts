// URLSearchParams has already decoded the outer redirect parameter. Do not
// decode it again: validate the value that React Router will actually receive.
export const getSafeRedirectPath = (redirect: string | null | undefined) => {
  if (!redirect || !redirect.startsWith('/') || redirect.startsWith('//')) return null;

  // Reject raw and percent-encoded backslashes and ASCII controls, including
  // nested percent-encoded variants, and an encoded second leading slash.
  if (redirect.includes('\\')
      || [...redirect].some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)
      || /%(?:25)*(?:5c|0[0-9a-f]|1[0-9a-f]|7f)/i.test(redirect)
      || /^\/%(?:25)*2f/i.test(redirect)) return null;

  const base = 'https://redirect.invalid';
  try {
    if (new URL(redirect, base).origin !== base) return null;
  } catch {
    return null;
  }

  return redirect;
};

export const getLoginRequestPath = (redirect: string | null | undefined) => {
  const safeRedirect = getSafeRedirectPath(redirect);
  return safeRedirect
    ? `/auth/login?${new URLSearchParams({ returnUrl: safeRedirect }).toString()}`
    : '/auth/login';
};
