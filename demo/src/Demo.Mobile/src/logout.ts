export async function logoutLocally(
  token: string | null,
  clearSession: (message?: string) => Promise<void>,
  revokeSession: (token: string) => Promise<unknown>,
): Promise<void> {
  if (token) void Promise.resolve().then(() => revokeSession(token)).catch(() => {});
  await clearSession(token ? "已退出本机登录，服务端撤销状态未确认。" : undefined);
}
