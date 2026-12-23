import { AbstractBaseMiddleware } from "../structs.js";


/**
 * This works only in case of CSRF_COOKIE_HTTPONLY = False.
 */
export class CsrfMiddleware extends AbstractBaseMiddleware {
  constructor(
    private readonly httpHeaderCsrfToken: string = "X-CSRFToken",
    private readonly cookieNameCsrfToken: string = "csrftoken",
    private readonly httpHeaderCsrfRequired: string = "X-Csrf-Required",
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
    if (!response.headers.has(this.httpHeaderCsrfRequired)) return [response, request];

    const csrfToken = this.getCookie(this.cookieNameCsrfToken);
    if (!csrfToken) return [response, request];

    const retryRequest = request.clone();
    retryRequest.headers.set(this.httpHeaderCsrfToken, csrfToken);
    const retryResponse = await fetch(retryRequest);

    return [retryResponse, retryRequest];
  }
}