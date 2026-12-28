import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { getProfile, getSession, logout, startLogin } from '../api/bffClient'
import type { DemoUser, ProfileResponse, StatusState } from '../types/auth'

const defaultProfilePayload = '等待调用 /api/profile'

function getSessionIdentity(user: DemoUser | null) {
  if (!user) return null
  if (user.sub) return `sub:${user.sub}`

  return JSON.stringify([
    user.preferred_username ?? null,
    user.email ?? null,
    user.phone_number ?? null,
    user.name ?? null,
  ])
}

export function useAuthSession() {
  const [loading, setLoading] = useState(true)
  const [authenticated, setAuthenticated] = useState(false)
  const [user, setUser] = useState<DemoUser | null>(null)
  const [profilePayload, setProfilePayload] = useState(defaultProfilePayload)
  const [status, setStatus] = useState<StatusState>({ type: 'info', message: '正在检查登录状态...' })
  const sessionRevisionRef = useRef(0)
  const sessionIdentityRef = useRef<string | null>(null)
  const refreshRequestRef = useRef(0)
  const profileRequestRef = useRef(0)

  const isCallbackRoute = useMemo(() => window.location.pathname === '/auth/callback', [])

  const clearSessionState = useCallback(() => {
    sessionRevisionRef.current += 1
    profileRequestRef.current += 1
    sessionIdentityRef.current = null
    setAuthenticated(false)
    setUser(null)
    setProfilePayload(defaultProfilePayload)
  }, [])

  const invalidateSession = useCallback(() => {
    refreshRequestRef.current += 1
    setLoading(false)
    clearSessionState()
  }, [clearSessionState])

  const refreshSession = useCallback(async () => {
    const requestId = ++refreshRequestRef.current
    try {
      setLoading(true)
      const result = await getSession()
      if (requestId !== refreshRequestRef.current) return

      if (result.status === 401 || !result.data || !result.data.isAuthenticated) {
        invalidateSession()
        setStatus({ type: 'info', message: '当前未登录，请点击“使用 NexusAuth 登录”。' })
        return
      }

      const nextIdentity = getSessionIdentity(result.data.user)
      if (sessionIdentityRef.current !== nextIdentity) {
        clearSessionState()
      }

      sessionIdentityRef.current = nextIdentity
      setAuthenticated(result.data.isAuthenticated)
      setUser(result.data.user)
      setStatus({ type: 'info', message: '当前已登录，服务端会话有效。' })
    } catch (error) {
      if (requestId !== refreshRequestRef.current) return
      setStatus({ type: 'error', message: `会话检查失败：${(error as Error).message}` })
    } finally {
      if (requestId === refreshRequestRef.current) {
        setLoading(false)
      }
    }
  }, [clearSessionState, invalidateSession])

  useEffect(() => {
    if (isCallbackRoute) {
      window.history.replaceState({}, '', '/')
      setStatus({ type: 'info', message: '登录成功，正在刷新会话状态...' })
    }

    void refreshSession()

    return () => {
      refreshRequestRef.current += 1
      sessionRevisionRef.current += 1
      profileRequestRef.current += 1
    }
  }, [isCallbackRoute, refreshSession])

  async function handleLogin() {
    try {
      setStatus({ type: 'info', message: '正在请求 BFF 生成授权地址...' })
      const result = await startLogin()
      if (!result.data?.authorizeUrl) {
        setStatus({ type: 'error', message: '登录初始化失败。' })
        return
      }

      window.location.href = result.data.authorizeUrl
    } catch (error) {
      setStatus({ type: 'error', message: `登录初始化失败：${(error as Error).message}` })
    }
  }

  async function handleLogout() {
    refreshRequestRef.current += 1
    const sessionRevision = ++sessionRevisionRef.current
    profileRequestRef.current += 1
    setLoading(false)
    try {
      setStatus({ type: 'info', message: '正在退出登录...' })
      const result = await logout()
      if (sessionRevision !== sessionRevisionRef.current) return

      if (result.status < 200 || result.status >= 300) {
        setStatus({ type: 'error', message: `退出失败（HTTP ${result.status}），会话状态尚未确认，请重试或刷新页面检查。` })
        return
      }

      invalidateSession()
      if (result.data?.logoutUrl) {
        window.location.href = result.data.logoutUrl
        return
      }

      setStatus({ type: 'info', message: '已退出登录。' })
    } catch (error) {
      if (sessionRevision !== sessionRevisionRef.current) return
      setStatus({ type: 'error', message: `退出失败：${(error as Error).message}。会话状态尚未确认，请重试或刷新页面检查。` })
    }
  }

  async function handleLoadProfile() {
    const requestId = ++profileRequestRef.current
    const sessionRevision = sessionRevisionRef.current
    try {
      setStatus({ type: 'info', message: '正在调用受保护的业务接口...' })
      const result = await getProfile()
      if (sessionRevision !== sessionRevisionRef.current) return

      if (result.status === 401) {
        invalidateSession()
        setStatus({ type: 'error', message: '服务端会话已失效，请重新登录。' })
        return
      }

      if (requestId !== profileRequestRef.current) return
      if (result.status < 200 || result.status >= 300) {
        setStatus({ type: 'error', message: `业务接口调用失败（HTTP ${result.status}）。` })
        return
      }
      if (!result.data) {
        setStatus({ type: 'error', message: '业务接口未返回资料。' })
        return
      }
      setProfilePayload(JSON.stringify(result.data satisfies ProfileResponse, null, 2))
      setStatus({ type: 'info', message: '业务接口调用成功。' })
    } catch (error) {
      if (requestId !== profileRequestRef.current || sessionRevision !== sessionRevisionRef.current) return
      setStatus({ type: 'error', message: `业务接口调用失败：${(error as Error).message}` })
    }
  }

  return {
    loading,
    authenticated,
    user,
    profilePayload,
    status,
    refreshSession,
    handleLogin,
    handleLogout,
    handleLoadProfile,
  }
}
