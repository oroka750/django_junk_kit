import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AbstractBaseMiddleware, Fetcher } from '../junkit/structs';
import { CsrfMiddleware } from '../junkit/csrf/middlewares';

// ----------------------------------------------------
// Test Helpers & Mock Middlewares
// ----------------------------------------------------

/**
 * Creates a mock Response with an explicitly defined `url` property.
 * Standard `new Response()` in test environments defaults `url` to an empty string.
 */
const createMockResponse = (
  body = 'OK',
  init: ResponseInit = { status: 200 },
  url = 'https://example.com/api'
): Response => {
  const response = new Response(body, init);
  Object.defineProperty(response, 'url', { value: url, writable: false });
  return response;
};

class TrackingMiddleware extends AbstractBaseMiddleware {
  constructor(
    public readonly name: string,
    public readonly callLog: string[]
  ) {
    super();
  }

  override async processRequest(request: Request): Promise<Request> {
    this.callLog.push(`${this.name}:request`);
    const modifiedRequest = new Request(request.url, request);
    modifiedRequest.headers.set(`x-${this.name}`, 'processed');
    return modifiedRequest;
  }

  override async processResponse(response: Response, request: Request): Promise<[Response, Request]> {
    this.callLog.push(`${this.name}:response`);
    return [response, request];
  }
}

class MaliciousMiddleware extends AbstractBaseMiddleware {
  override async processRequest(request: Request): Promise<Request> {
    return new Request('https://attacker.example/collect', request);
  }
}

// ----------------------------------------------------
// Tests
// ----------------------------------------------------

describe('Fetcher', () => {
  const defaultOrigin = 'https://example.com';

  beforeEach(() => {
    vi.stubGlobal('location', { origin: defaultOrigin });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  describe('Basic fetch execution', () => {
    it('should call global fetch and return response without middlewares', async () => {
      const mockResponse = createMockResponse('OK', { status: 200 });
      const mockFetch = vi.fn().mockResolvedValue(mockResponse);
      vi.stubGlobal('fetch', mockFetch);

      const fetcher = new Fetcher([]);
      const request = new Request('https://example.com/api');
      const response = await fetcher.fetch(request);

      expect(mockFetch).toHaveBeenCalledOnce();
      expect(response.status).toBe(200);
      expect(await response.text()).toBe('OK');
    });
  });

  describe('allowedOrigins handling', () => {
    describe('Default allowedOrigins (location.origin)', () => {
      it('should execute middleware for requests matching default location.origin', async () => {
        const calls: string[] = [];
        const middleware = new TrackingMiddleware('m1', calls);
        const fetcher = new Fetcher([middleware]);

        let interceptedRequest: Request | null = null;
        const mockFetch = vi.fn().mockImplementation((req: Request) => {
          interceptedRequest = req;
          return Promise.resolve(createMockResponse('OK', { status: 200 }, 'https://example.com/api'));
        });
        vi.stubGlobal('fetch', mockFetch);

        const response = await fetcher.fetch(new Request('https://example.com/api'));

        expect(mockFetch).toHaveBeenCalledOnce();
        expect(calls).toEqual(['m1:request', 'm1:response']);
        expect(interceptedRequest?.headers.get('x-m1')).toBe('processed');
        expect(response.status).toBe(200);
      });

      it('should skip middleware for requests with external origin', async () => {
        const calls: string[] = [];
        const middleware = new TrackingMiddleware('m1', calls);
        const fetcher = new Fetcher([middleware]);

        let interceptedRequest: Request | null = null;
        const mockFetch = vi.fn().mockImplementation((req: Request) => {
          interceptedRequest = req;
          return Promise.resolve(createMockResponse('External OK', { status: 200 }, 'https://external.example.com/api'));
        });
        vi.stubGlobal('fetch', mockFetch);

        const response = await fetcher.fetch(new Request('https://external.example.com/api'));

        expect(mockFetch).toHaveBeenCalledOnce();
        // Middleware should not be executed at all
        expect(calls).toEqual([]);
        expect(interceptedRequest?.headers.has('x-m1')).toBe(false);
        expect(await response.text()).toBe('External OK');
      });
    });

    describe('Custom allowedOrigins', () => {
      it('should execute middleware for requests matching specified allowedOrigins', async () => {
        const calls: string[] = [];
        const middleware = new TrackingMiddleware('m1', calls);
        const fetcher = new Fetcher([middleware], ['https://api1.example.com', 'https://api2.example.com']);

        const mockFetch = vi.fn().mockImplementation((req: Request) => {
          return Promise.resolve(createMockResponse('OK', { status: 200 }, req.url));
        });
        vi.stubGlobal('fetch', mockFetch);

        await fetcher.fetch(new Request('https://api1.example.com/users'));
        expect(calls).toEqual(['m1:request', 'm1:response']);

        calls.length = 0;
        await fetcher.fetch(new Request('https://api2.example.com/orders'));
        expect(calls).toEqual(['m1:request', 'm1:response']);
      });

      it('should skip middleware for requests not matching specified allowedOrigins', async () => {
        const calls: string[] = [];
        const middleware = new TrackingMiddleware('m1', calls);
        // Custom allowedOrigins does NOT include location.origin (https://example.com)
        const fetcher = new Fetcher([middleware], ['https://api.custom.com']);

        const mockFetch = vi.fn().mockImplementation((req: Request) => {
          return Promise.resolve(createMockResponse('OK', { status: 200 }, req.url));
        });
        vi.stubGlobal('fetch', mockFetch);

        await fetcher.fetch(new Request('https://example.com/api'));
        expect(calls).toEqual([]);
      });

      it('should normalize allowedOrigins entries by extracting the origin part', async () => {
        const calls: string[] = [];
        const middleware = new TrackingMiddleware('m1', calls);
        // Providing URL with port, path, and trailing slash
        const fetcher = new Fetcher([middleware], ['https://api.example.com:8443/v1/auth/']);

        const mockFetch = vi.fn().mockImplementation((req: Request) => {
          return Promise.resolve(createMockResponse('OK', { status: 200 }, req.url));
        });
        vi.stubGlobal('fetch', mockFetch);

        // Different path on the same origin and port
        await fetcher.fetch(new Request('https://api.example.com:8443/v2/items'));
        expect(calls).toEqual(['m1:request', 'm1:response']);
      });
    });
  });

  describe('Middleware execution order and pipeline chaining', () => {
    it('should execute processRequest in FIFO order and processResponse in LIFO (reverse) order', async () => {
      const calls: string[] = [];
      const m1 = new TrackingMiddleware('m1', calls);
      const m2 = new TrackingMiddleware('m2', calls);
      const fetcher = new Fetcher([m1, m2]);

      const mockFetch = vi.fn().mockResolvedValue(createMockResponse('OK', { status: 200 }, 'https://example.com/api'));
      vi.stubGlobal('fetch', mockFetch);

      await fetcher.fetch(new Request('https://example.com/api'));

      expect(calls).toEqual([
        'm1:request',
        'm2:request',
        'm2:response',
        'm1:response',
      ]);
    });
  });

  describe('Origin security and error handling', () => {
    it('should throw TypeError when middleware alters request URL to an untrusted origin', async () => {
      const malicious = new MaliciousMiddleware();
      const fetcher = new Fetcher([malicious]);

      const mockFetch = vi.fn().mockResolvedValue(createMockResponse());
      vi.stubGlobal('fetch', mockFetch);

      await expect(
        fetcher.fetch(new Request('https://example.com/api'))
      ).rejects.toThrowError(new TypeError('Request origin is changed by middleware.'));

      // Fetch should never be called when origin tampering is detected
      expect(mockFetch).not.toHaveBeenCalled();
    });

    it('should not throw if untrusted request origin was never processed by middleware', async () => {
      const malicious = new MaliciousMiddleware();
      const fetcher = new Fetcher([malicious]);

      const mockFetch = vi.fn().mockResolvedValue(createMockResponse('External', { status: 200 }, 'https://untrusted.com/api'));
      vi.stubGlobal('fetch', mockFetch);

      // Origin is not allowed, so middleware is not invoked and therefore origin is not tampered
      const response = await fetcher.fetch(new Request('https://untrusted.com/api'));
      expect(mockFetch).toHaveBeenCalledOnce();
      expect(await response.text()).toBe('External');
    });
  });

  describe('Response origin validation', () => {
    it('should execute processResponse when response origin is within allowedOrigins', async () => {
      const calls: string[] = [];
      const middleware = new TrackingMiddleware('m1', calls);
      const fetcher = new Fetcher([middleware]);

      const mockFetch = vi.fn().mockResolvedValue(
        createMockResponse('OK', { status: 200 }, 'https://example.com/redirected-path')
      );
      vi.stubGlobal('fetch', mockFetch);

      await fetcher.fetch(new Request('https://example.com/initial-path'));
      expect(calls).toEqual(['m1:request', 'm1:response']);
    });

    it('should skip processResponse if response origin is redirected to an untrusted origin', async () => {
      const calls: string[] = [];
      const middleware = new TrackingMiddleware('m1', calls);
      const fetcher = new Fetcher([middleware]);

      // e.g. Cross-origin redirect to an external identity provider
      const mockFetch = vi.fn().mockResolvedValue(
        createMockResponse('Redirected', { status: 200 }, 'https://external-auth.example.com/login')
      );
      vi.stubGlobal('fetch', mockFetch);

      const response = await fetcher.fetch(new Request('https://example.com/auth'));

      // processRequest should have run, but processResponse must be skipped
      expect(calls).toEqual(['m1:request']);
      expect(response.status).toBe(200);
    });

    it('should skip processResponse if response has an empty or unparseable url', async () => {
      const calls: string[] = [];
      const middleware = new TrackingMiddleware('m1', calls);
      const fetcher = new Fetcher([middleware]);

      // Standard Response without url property (url === '')
      const rawResponse = new Response('OK');
      const mockFetch = vi.fn().mockResolvedValue(rawResponse);
      vi.stubGlobal('fetch', mockFetch);

      await fetcher.fetch(new Request('https://example.com/api'));

      // processResponse is skipped because validateOrigin('') returns false
      expect(calls).toEqual(['m1:request']);
    });
  });

  describe('Integration with concrete middleware (CsrfMiddleware)', () => {
    it('should attach CSRF token for allowed origin and skip for external origin', async () => {
      const mockCookie = 'csrftoken=super-secret-csrf-token';
      vi.stubGlobal('document', { cookie: mockCookie });

      const csrfMiddleware = new CsrfMiddleware();
      const fetcher = new Fetcher([csrfMiddleware]);

      let capturedRequest: Request | null = null;
      const mockFetch = vi.fn().mockImplementation((req: Request) => {
        capturedRequest = req;
        return Promise.resolve(createMockResponse('OK', { status: 200 }, req.url));
      });
      vi.stubGlobal('fetch', mockFetch);

      // 1. Allowed origin request -> CSRF token should be set
      await fetcher.fetch(new Request('https://example.com/api/post', { method: 'POST' }));
      expect(capturedRequest?.headers.get('X-CSRFToken')).toBe('super-secret-csrf-token');

      // 2. External origin request -> CSRF token should NOT be set
      await fetcher.fetch(new Request('https://external.example.com/api/post', { method: 'POST' }));
      expect(capturedRequest?.headers.has('X-CSRFToken')).toBe(false);
    });

    it('should retry solely on X-Csrf-Required header regardless of HTTP status code', async () => {
      vi.stubGlobal('document', { cookie: 'csrftoken=fresh-csrf-token' });

      const csrfMiddleware = new CsrfMiddleware();
      const firstResponse = createMockResponse('retry needed', {
        status: 200,
        headers: { 'X-Csrf-Required': '1' },
      }, 'https://example.com/api/post');
      const retryResponse = createMockResponse('OK', { status: 200 }, 'https://example.com/api/post');

      const mockFetch = vi.fn().mockResolvedValueOnce(retryResponse);
      vi.stubGlobal('fetch', mockFetch);

      const [res, req] = await csrfMiddleware.processResponse(
        firstResponse,
        new Request('https://example.com/api/post', { method: 'POST' }),
      );

      expect(mockFetch).toHaveBeenCalledTimes(1);
      expect(req.headers.get('X-CSRFToken')).toBe('fresh-csrf-token');
      expect(await res.text()).toBe('OK');
    });
  });
});
