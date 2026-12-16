import { beforeEach, describe, expect, it, vi } from 'vitest'
import { Fetcher } from '../junkit/structs'
import { AuthenticationMiddleware } from '../junkit/auth/middlewares'

const { startAuthenticationMock } = vi.hoisted(() => ({
  startAuthenticationMock: vi.fn(),
}))

vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: startAuthenticationMock,
}))

const createResponse = (body: string, init: ResponseInit = {}) => {
  const response = new Response(body, init)
  Object.defineProperty(response, 'url', { value: 'https://example.com/accounts/' })
  return response
}

describe('AuthenticationMiddleware', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    startAuthenticationMock.mockResolvedValue({
      id: 'credential-id',
      rawId: 'credential-id',
      response: {},
      type: 'public-key',
    })
    vi.stubGlobal('location', { origin: 'https://example.com' })
  })

  it('authenticates only a 403 response with WebAuthn options and re-enters the middleware pipeline', async () => {
    const authenticationResponse = {
      id: 'credential-id',
      rawId: 'credential-id',
      response: {},
      type: 'public-key',
    }
    startAuthenticationMock.mockResolvedValue(authenticationResponse)
    const challenge = createResponse('{"error":"authentication required"}', {
      status: 403,
      headers: { 'X-Webauthn-Options': '{"challenge":"challenge"}' },
    })
    const success = createResponse('{"credentials":[]}', { status: 200 })
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(challenge)
      .mockResolvedValueOnce(success)
    vi.stubGlobal('fetch', fetchMock)

    const response = await new Fetcher([new AuthenticationMiddleware()])
      .fetch(new Request('https://example.com/accounts/'))

    expect(response.status).toBe(200)
    expect(startAuthenticationMock).toHaveBeenCalledOnce()
    const retriedRequest = fetchMock.mock.calls[1][0] as Request
    expect(retriedRequest.headers.get('X-Webauthn-Response')).toBe(JSON.stringify(authenticationResponse))
  })

  it('does not treat an unrelated 403 response as an authentication challenge', async () => {
    const powRequired = createResponse('{"error":"pow required"}', { status: 403 })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(powRequired))

    const response = await new Fetcher([new AuthenticationMiddleware()])
      .fetch(new Request('https://example.com/accounts/'))

    expect(response.status).toBe(403)
    expect(startAuthenticationMock).not.toHaveBeenCalled()
  })
})
