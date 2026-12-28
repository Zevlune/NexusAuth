import { act, StrictMode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type {
  DemoUser,
  LogoutResponse,
  ProfileResponse,
  RequestResult,
  SessionResponse,
} from '../types/auth'

const api = vi.hoisted(() => ({
  getProfile: vi.fn(),
  getSession: vi.fn(),
  logout: vi.fn(),
  startLogin: vi.fn(),
}))

vi.mock('../api/bffClient', () => api)

import { useAuthSession } from './useAuthSession'

type AuthSession = ReturnType<typeof useAuthSession>

const defaultProfilePayload = '等待调用 /api/profile'
let current: AuthSession
let container: HTMLDivElement
let root: Root

function HookProbe() {
  current = useAuthSession()
  return null
}

function sessionResult(user: DemoUser): RequestResult<SessionResponse> {
  return {
    status: 200,
    data: {
      isAuthenticated: true,
      user,
      expiresIn: 3600,
    },
  }
}

function profileResult(user: DemoUser): RequestResult<ProfileResponse> {
  return {
    status: 200,
    data: {
      message: `profile-${user.sub}`,
      user,
      tokenType: 'server-session',
    },
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((resolvePromise) => {
    resolve = resolvePromise
  })

  return { promise, resolve }
}

async function mountWithSession(user: DemoUser) {
  api.getSession.mockResolvedValue(sessionResult(user))

  await act(async () => {
    root.render(
      <StrictMode>
        <HookProbe />
      </StrictMode>,
    )
    await Promise.resolve()
  })
  await vi.waitFor(() => {
    expect(current.user?.sub).toBe(user.sub)
    expect(current.loading).toBe(false)
  })
}

async function loadProfile(result: RequestResult<ProfileResponse>) {
  api.getProfile.mockResolvedValueOnce(result)
  await act(async () => {
    await current.handleLoadProfile()
  })
}

describe('useAuthSession', () => {
  beforeEach(async () => {
    Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })
    window.history.replaceState({}, '', '/')
    api.getProfile.mockReset()
    api.getSession.mockReset()
    api.logout.mockReset()
    api.startLogin.mockReset()
    container = document.createElement('div')
    document.body.append(container)
    root = createRoot(container)
  })

  afterEach(async () => {
    await act(async () => {
      root.unmount()
    })
    container.remove()
  })

  it('discards profile A when A returns after switching to B and accepts current B data', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    const bob = { sub: 'bob', preferred_username: 'bob' }
    await mountWithSession(alice)
    await loadProfile(profileResult(alice))

    const delayedAlice = deferred<RequestResult<ProfileResponse>>()
    let delayedRequest!: Promise<void>
    api.getProfile.mockReturnValueOnce(delayedAlice.promise)
    await act(async () => {
      delayedRequest = current.handleLoadProfile()
      await Promise.resolve()
    })

    api.getSession.mockResolvedValueOnce(sessionResult(bob))
    await act(async () => {
      await current.refreshSession()
    })

    expect(current.user?.sub).toBe('bob')
    expect(current.profilePayload).toBe(defaultProfilePayload)

    await act(async () => {
      delayedAlice.resolve(profileResult(alice))
      await delayedRequest
    })

    expect(current.user?.sub).toBe('bob')
    expect(current.profilePayload).toBe(defaultProfilePayload)

    await loadProfile(profileResult(bob))
    expect(JSON.parse(current.profilePayload).user.sub).toBe('bob')
  })

  it('clears the user and profile when the profile request returns 401', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)
    await loadProfile(profileResult(alice))

    await loadProfile({ status: 401, data: null })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()
    expect(current.profilePayload).toBe(defaultProfilePayload)
    expect(current.status).toEqual({ type: 'error', message: '服务端会话已失效，请重新登录。' })
  })

  it('does not let an in-flight session refresh restore authentication after a profile 401', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)

    const delayedRefresh = deferred<RequestResult<SessionResponse>>()
    let refreshRequest!: Promise<void>
    api.getSession.mockReturnValueOnce(delayedRefresh.promise)
    await act(async () => {
      refreshRequest = current.refreshSession()
      await Promise.resolve()
    })

    expect(current.loading).toBe(true)
    await loadProfile({ status: 401, data: null })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()
    expect(current.loading).toBe(false)

    await act(async () => {
      delayedRefresh.resolve(sessionResult(alice))
      await refreshRequest
    })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()
    expect(current.profilePayload).toBe(defaultProfilePayload)
  })

  it('treats a 401 from a superseded profile request as terminal for the current session', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)

    const olderProfile = deferred<RequestResult<ProfileResponse>>()
    const newerProfile = deferred<RequestResult<ProfileResponse>>()
    let olderRequest!: Promise<void>
    let newerRequest!: Promise<void>
    api.getProfile.mockReturnValueOnce(olderProfile.promise)
    await act(async () => {
      olderRequest = current.handleLoadProfile()
      await Promise.resolve()
    })
    api.getProfile.mockReturnValueOnce(newerProfile.promise)
    await act(async () => {
      newerRequest = current.handleLoadProfile()
      await Promise.resolve()
    })

    await act(async () => {
      olderProfile.resolve({ status: 401, data: null })
      await olderRequest
    })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()

    await act(async () => {
      newerProfile.resolve(profileResult(alice))
      await newerRequest
    })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()
    expect(current.profilePayload).toBe(defaultProfilePayload)
  })

  it('ignores an in-flight profile success after a session refresh returns 401', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)

    const delayedProfile = deferred<RequestResult<ProfileResponse>>()
    let profileRequest!: Promise<void>
    api.getProfile.mockReturnValueOnce(delayedProfile.promise)
    await act(async () => {
      profileRequest = current.handleLoadProfile()
      await Promise.resolve()
    })

    api.getSession.mockResolvedValueOnce({ status: 401, data: null })
    await act(async () => {
      await current.refreshSession()
    })

    expect(current.authenticated).toBe(false)
    expect(current.loading).toBe(false)

    await act(async () => {
      delayedProfile.resolve(profileResult(alice))
      await profileRequest
    })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()
    expect(current.profilePayload).toBe(defaultProfilePayload)
  })

  it('keeps logout available and reports an uncertain session after a 403', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)

    const delayedProfile = deferred<RequestResult<ProfileResponse>>()
    let profileRequest!: Promise<void>
    api.getProfile.mockReturnValueOnce(delayedProfile.promise)
    await act(async () => {
      profileRequest = current.handleLoadProfile()
      await Promise.resolve()
    })

    api.logout.mockResolvedValueOnce({ status: 403, data: { error: 'forbidden' } })
    await act(async () => {
      await current.handleLogout()
    })

    expect(current.authenticated).toBe(true)
    expect(current.status.type).toBe('error')
    expect(current.status.message).toContain('会话状态尚未确认')
    await act(async () => {
      delayedProfile.resolve(profileResult(alice))
      await profileRequest
    })
    expect(current.profilePayload).toBe(defaultProfilePayload)
    expect(current.status.type).toBe('error')

    api.logout.mockResolvedValueOnce({ status: 200, data: {} satisfies LogoutResponse })
    await act(async () => {
      await current.handleLogout()
    })
    expect(current.authenticated).toBe(false)
    expect(current.status.message).toBe('已退出登录。')
  })

  it.each([
    { status: 500, data: { error: 'server_error' } },
    { status: 500, data: null },
  ])('reports profile HTTP errors without displaying them as profile data', async (result) => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)
    await loadProfile(result as RequestResult<ProfileResponse>)

    expect(current.authenticated).toBe(true)
    expect(current.profilePayload).toBe(defaultProfilePayload)
    expect(current.status.type).toBe('error')
    expect(current.status.message).toContain('500')
  })

  it('reports an uncertain session after a logout network error', async () => {
    await mountWithSession({ sub: 'alice' })
    api.logout.mockRejectedValueOnce(new Error('network error'))

    await act(async () => {
      await current.handleLogout()
    })

    expect(current.authenticated).toBe(true)
    expect(current.status.type).toBe('error')
    expect(current.status.message).toContain('会话状态尚未确认')
  })

  it('ignores a profile error from a superseded request', async () => {
    const alice = { sub: 'alice' }
    await mountWithSession(alice)
    const delayedProfile = deferred<RequestResult<ProfileResponse>>()
    let profileRequest!: Promise<void>
    api.getProfile.mockReturnValueOnce(delayedProfile.promise)
    await act(async () => {
      profileRequest = current.handleLoadProfile()
      await Promise.resolve()
    })
    await loadProfile(profileResult(alice))
    await act(async () => {
      delayedProfile.resolve({ status: 500, data: null })
      await profileRequest
    })

    expect(JSON.parse(current.profilePayload).user.sub).toBe('alice')
    expect(current.status.message).toBe('业务接口调用成功。')
  })

  it('clears the user and ignores profile work still running when logout completes', async () => {
    const alice = { sub: 'alice', preferred_username: 'alice' }
    await mountWithSession(alice)
    await loadProfile(profileResult(alice))

    const delayedAlice = deferred<RequestResult<ProfileResponse>>()
    let delayedRequest!: Promise<void>
    api.getProfile.mockReturnValueOnce(delayedAlice.promise)
    await act(async () => {
      delayedRequest = current.handleLoadProfile()
      await Promise.resolve()
    })

    api.logout.mockResolvedValueOnce({ status: 200, data: {} satisfies LogoutResponse })
    await act(async () => {
      await current.handleLogout()
    })

    expect(current.authenticated).toBe(false)
    expect(current.user).toBeNull()
    expect(current.profilePayload).toBe(defaultProfilePayload)

    await act(async () => {
      delayedAlice.resolve(profileResult(alice))
      await delayedRequest
    })

    expect(current.user).toBeNull()
    expect(current.profilePayload).toBe(defaultProfilePayload)
  })
})
