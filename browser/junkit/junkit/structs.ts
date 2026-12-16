export abstract class AbstractBaseMiddleware {
/**
 * Middleware must not consume the body of the given Request/Response.
 * Middleware must not change request/response url.
 * Use clone() if necessary.
 */

  // ------------------------------------------
  // Helper Methods
  // ------------------------------------------

  getCookie(name: string): string | null {
    const prefix = `${name}=`;

    for (const cookie of document.cookie.split(';')) {
      const trimmedCookie = cookie.trim();

      if (trimmedCookie.startsWith(prefix)) {
        return trimmedCookie.slice(prefix.length);
      }
    }

    return null;
  }

  // ------------------------------------------
  // Adaptor Properties / Methods
  // ------------------------------------------

  async processRequest(request: Request): Promise<Request> {
    return request
  }

  async processResponse(
    response: Response,
    request: Request,
    fetchWithMiddlewares?: (request: Request) => Promise<Response>,
  ): Promise<[Response, Request]> {
    return [response, request]
  }
}


export class Fetcher {
  private readonly allowedOrigins: string[]

  constructor(
    private readonly middlewares: AbstractBaseMiddleware[],
    allowedOrigins?: string[]
  ) {
    this.allowedOrigins = (allowedOrigins ?? [location.origin]).map(origin => new URL(origin).origin)
  }

  // ------------------------------------------
  // Adaptor Properties / Methods
  // ------------------------------------------

  protected pendingRequest: number = 0
  protected signalStatusUpdate(): void {}

  // ------------------------------------------
  // Private Methods
  // ------------------------------------------

  private validateOrigin(url: string): boolean {
    if (!url) return false
    try {
      const origin = new URL(url).origin
      return this.allowedOrigins.includes(origin)
    } catch {
      return false
    }
  }

  private async fetchWithMiddlewares(request: Request): Promise<Response> {
    const shouldProcessWithMiddleware = this.validateOrigin(request.url)
    if (shouldProcessWithMiddleware) {
      for (const middleware of this.middlewares) {
        request = await middleware.processRequest(request)
      }

      if (!this.validateOrigin(request.url)) {
        throw new TypeError('Request origin is changed by middleware.')
      }
    }

    let response = await fetch(request.clone(), {})

    if (shouldProcessWithMiddleware && this.validateOrigin(response.url)) {
      for (const middleware of [...this.middlewares].reverse()) {
        const [nextResponse, nextRequest] = await middleware.processResponse(
          response,
          request,
          retryRequest => this.fetchWithMiddlewares(retryRequest),
        )
        response = nextResponse
        request = nextRequest
      }
    }

    return response
  }

  // ------------------------------------------
  // Public Methods
  // ------------------------------------------

  async fetch(
    input: RequestInfo | URL, 
    init?: RequestInit
  ): Promise<Response> {
    try {
      this.pendingRequest++;
      this.signalStatusUpdate();

      return await this.fetchWithMiddlewares(new Request(input, init))

    } finally {
      this.pendingRequest--;
      this.signalStatusUpdate();
    }
  }
}
