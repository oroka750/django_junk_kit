import { AbstractBaseMiddleware } from "../structs";


/**
 * This works only in case of CSRF_COOKIE_HTTPONLY = False.
 */
export class CsrfMiddleware extends AbstractBaseMiddleware {
  constructor(
    private readonly httpHeaderCsrfToken: string = "X-CSRFToken",
    private readonly cookieNameCsrfToken: string = "csrftoken",
  ) {
    super();
  }

  async processRequest(request: Request): Promise<Request> {
    const csrfToken = this.getCookie(this.cookieNameCsrfToken);
    if (csrfToken) request.headers.set(this.httpHeaderCsrfToken, csrfToken);

    return request;
  }

  async processResponse(
    response: Response,
    request: Request,
  ): Promise<[Response, Request]> {
    const csrfToken = this.getCookie(this.cookieNameCsrfToken);
    if (!csrfToken) return [response, request];
    if (response.status !== 403) return [response, request];

    let retryRequest = request.clone();
    let retryResponse = response.clone();
    const body = await retryResponse.json().catch(() => null);

    if (body?.detail !== "CSRF Failed: CSRF token from the 'X-Csrftoken' HTTP header incorrect.") {
      return [response, request];
    }

    retryRequest.headers.set(this.httpHeaderCsrfToken, csrfToken);
    retryResponse = await fetch(retryRequest);

    return [retryResponse, retryRequest];
  }
}