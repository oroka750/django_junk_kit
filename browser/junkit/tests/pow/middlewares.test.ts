import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { PowMiddleware } from '../../webkit/pow/middlewares'
import { PowRequest, PowRequestStatusCode, PowResponse, PowOptions, HashAlgorithm } from '../../webkit/pow/helpers/structs'

const { mockWorkerSolve } = vi.hoisted(() => ({
  mockWorkerSolve: vi.fn(),
}))

vi.mock('../../webkit/pow/webworker/powWorkerMT', () => ({
  PowWorkerMainThreadAPI: vi.fn().mockImplementation(function () {
    return {
      solvePow: mockWorkerSolve,
    }
  }),
}))

// Mock storage for Node / test environment
class MockStorage implements Storage {
  private store = new Map<string, string>()
  get length() { return this.store.size }
  clear() { this.store.clear() }
  getItem(key: string) { return this.store.get(key) ?? null }
  key(index: number) { return Array.from(this.store.keys())[index] ?? null }
  removeItem(key: string) { this.store.delete(key) }
  setItem(key: string, value: string) { this.store.set(key, value) }
}

const mockStorage = new MockStorage()

// Helper factory to create a valid PowOptions instance for testing
const createTestOptions = () => {
  return new PowOptions(
    new Uint8Array([1, 2, 3]), // challenge
    1,                         // nonceMinSize
    8,                         // nonceMaxSize
    1,                         // difficulty
    0,                         // timein
    300,                       // timeout
    Math.floor(Date.now() / 1000), // signingTime
    HashAlgorithm.SHA256,      // algorithm
    new Uint8Array([4, 5, 6]), // signature
  )
}

const createPowRequiredResponse = (options = createTestOptions()) => {
  const powReq = new PowRequest(options, PowRequestStatusCode.REQUIRED)
  return new Response(JSON.stringify({ error: 'pow required' }), {
    status: 403,
    headers: { 'X-Pow-Request': JSON.stringify(powReq) },
  })
}

describe('PowMiddleware', () => {
  let middleware: PowMiddleware

  const endpoint = 'https://example.com/api/v1/test'
  const headerReq = 'X-Pow-Request'
  const headerRes = 'X-Pow-Response'

  beforeEach(() => {
    vi.clearAllMocks()
    mockStorage.clear()

    if (typeof globalThis.localStorage === 'undefined') {
      vi.stubGlobal('localStorage', mockStorage)
    }
    if (typeof globalThis.sessionStorage === 'undefined') {
      vi.stubGlobal('sessionStorage', mockStorage)
    }

    mockWorkerSolve.mockImplementation(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10))
      return new Uint8Array([1, 2, 3])
    })

    middleware = new PowMiddleware(
      headerReq,
      headerRes,
    )
    ;(middleware as any).storage = mockStorage
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('should initialize with default headers when arguments omitted', () => {
    const defaultMiddleware = new PowMiddleware()
    expect(defaultMiddleware.httpHeaderPowRequest).toBe('X-Pow-Request')
    expect(defaultMiddleware.httpHeaderPowResponse).toBe('X-Pow-Response')
  })

  it('should pass request through without modifications if currentPowResponse is null', async () => {
    const request = new Request(endpoint, {
      method: 'GET',
    })

    const processedRequest = await middleware.processRequest(request)
    expect(processedRequest.headers.has(headerRes)).toBe(false)
  })

  it('should attach X-Pow-Response header if currentPowResponse is present in storage', async () => {
    const options = createTestOptions()
    const mockResponse = new PowResponse(options, new Uint8Array([1]))

    mockStorage.setItem('currentPowResponse', JSON.stringify(mockResponse))

    const request = new Request(endpoint, {
      method: 'GET',
    })

    const processedRequest = await middleware.processRequest(request)
    expect(processedRequest.headers.get(headerRes)).toBe(JSON.stringify(mockResponse))
  })

  it('should ignore responses that do not contain an X-Pow-Request header', async () => {
    const request = new Request(endpoint)
    const response = new Response('OK', { status: 200 })

    const [res, req] = await middleware.processResponse(response, request)
    expect(res.status).toBe(200)
    expect(req).toBe(request)
    expect(mockWorkerSolve).not.toHaveBeenCalled()
  })

  it('should pre-solve in the background when SUGGESTED status arrives', async () => {
    const options = createTestOptions()
    const powReq = new PowRequest(options, PowRequestStatusCode.SUGGESTED)
    const request = new Request(endpoint)
    const response = new Response('OK', {
      status: 200,
      headers: { [headerReq]: JSON.stringify(powReq) },
    })

    await middleware.processResponse(response, request)

    // Wait for the background rotation promise
    await (middleware as any).rotationsLocal

    // Verify worker was triggered in background and its response stored
    expect(mockWorkerSolve).toHaveBeenCalledTimes(1)
    expect(mockStorage.getItem('currentPowResponse')).not.toBeNull()
  })

  it('should block, solve, and retry when REQUIRED status arrives on 403', async () => {
    const successRetryResponse = new Response('Success after retry', {
      status: 200,
    })

    // Mock global fetch for the retry attempt
    const globalFetchMock = vi.fn().mockResolvedValue(successRetryResponse)
    vi.stubGlobal('fetch', globalFetchMock)

    const request = new Request(endpoint)

    const [res] = await middleware.processResponse(createPowRequiredResponse(), request)

    expect(mockWorkerSolve).toHaveBeenCalledTimes(1)
    expect(globalFetchMock).toHaveBeenCalledTimes(1)
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('Success after retry')
    expect(mockStorage.getItem('currentPowResponse')).not.toBeNull()
  })

  it('re-solves PoW when the first retry is still rejected, then retries again', async () => {
    const failedRetryResponse = createPowRequiredResponse(
      new PowOptions(
        new Uint8Array([7, 8, 9]),
        1,
        8,
        1,
        0,
        300,
        Math.floor(Date.now() / 1000),
        HashAlgorithm.SHA256,
        new Uint8Array([4, 5, 6]),
      ),
    )
    const successRetryResponse = new Response('Success after second retry', {
      status: 200,
    })
    const globalFetchMock = vi.fn()
      .mockResolvedValueOnce(failedRetryResponse)
      .mockResolvedValueOnce(successRetryResponse)
    vi.stubGlobal('fetch', globalFetchMock)

    const [response] = await middleware.processResponse(
      createPowRequiredResponse(),
      new Request(endpoint),
    )

    expect(globalFetchMock).toHaveBeenCalledTimes(2)
    expect(response.status).toBe(200)
    expect(await response.text()).toBe('Success after second retry')
    expect(mockWorkerSolve).toHaveBeenCalledTimes(2)
  })

  it('does not replay a successful request that asks for PoW for the next request', async () => {
    const response = new Response('Mutation succeeded', {
      status: 200,
      headers: { [headerReq]: JSON.stringify(new PowRequest(
        createTestOptions(),
        PowRequestStatusCode.EXHAUSTED,
      )) },
    })
    const globalFetchMock = vi.fn()
    vi.stubGlobal('fetch', globalFetchMock)

    const [result] = await middleware.processResponse(response, new Request(endpoint))
    await (middleware as any).rotationsLocal

    expect(result.status).toBe(200)
    expect(await result.text()).toBe('Mutation succeeded')
    expect(globalFetchMock).not.toHaveBeenCalled()
    expect(mockWorkerSolve).toHaveBeenCalledOnce()
    expect(mockStorage.getItem('currentPowResponse')).not.toBeNull()
  })

  it('does not replay an authentication challenge that also asks for the next PoW', async () => {
    const response = new Response('{"error":"authentication required"}', {
      status: 403,
      headers: { [headerReq]: JSON.stringify(new PowRequest(
        createTestOptions(),
        PowRequestStatusCode.EXHAUSTED,
      )) },
    })
    const globalFetchMock = vi.fn()
    vi.stubGlobal('fetch', globalFetchMock)

    const [result] = await middleware.processResponse(response, new Request(endpoint))
    await (middleware as any).rotationsLocal

    expect(result.status).toBe(403)
    expect(await result.text()).toBe('{"error":"authentication required"}')
    expect(globalFetchMock).not.toHaveBeenCalled()
    expect(mockWorkerSolve).toHaveBeenCalledOnce()
  })

  it('should prevent duplicate worker calls during concurrent REQUIRED responses', async () => {
    const initialResponse1 = createPowRequiredResponse()
    const initialResponse2 = createPowRequiredResponse()

    const successResponse = new Response('OK', { status: 200 })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(successResponse))

    const request1 = new Request(endpoint)
    const request2 = new Request(endpoint)

    // Fire two concurrent response processing tasks
    await Promise.all([
      middleware.processResponse(initialResponse1, request1),
      middleware.processResponse(initialResponse2, request2),
    ])

    // Due to mutex protection, worker solve should only execute once
    expect(mockWorkerSolve).toHaveBeenCalledTimes(1)
  })

  it('decides retry solely from PowRequestStatusCode.REQUIRED without checking HTTP status or body', async () => {
    const powRequiredWith200 = new Response('not-json', {
      status: 200,
      headers: {
        [headerReq]: JSON.stringify(new PowRequest(createTestOptions(), PowRequestStatusCode.REQUIRED)),
      },
    })
    const successRetryResponse = new Response('Success after retry', { status: 200 })
    const globalFetchMock = vi.fn().mockResolvedValue(successRetryResponse)
    vi.stubGlobal('fetch', globalFetchMock)

    const [res] = await middleware.processResponse(powRequiredWith200, new Request(endpoint))

    expect(mockWorkerSolve).toHaveBeenCalledTimes(1)
    expect(globalFetchMock).toHaveBeenCalledTimes(1)
    expect(await res.text()).toBe('Success after retry')
  })
})
