import { startAuthentication } from "@simplewebauthn/browser";
import { AbstractBaseMiddleware } from '../structs'

export class AuthenticationMiddleware extends AbstractBaseMiddleware {
  constructor (
    readonly httpHeaderAuthenticationOptions: string = "X-Webauthn-Options",
    readonly httpHeaderAuthenticationResponse: string = "X-Webauthn-Response",
  ) {
    super()
  }

  override async processResponse(
    response: Response,
    request: Request,
    fetchWithMiddlewares?: (request: Request) => Promise<Response>,
  ): Promise<[Response, Request]> {
    if (response.status !== 401 && response.status !== 403) return [response, request]

    const authenticationOptionsString = response.headers.get(this.httpHeaderAuthenticationOptions)
    if (!authenticationOptionsString) return [response, request]
    if (request.headers.has(this.httpHeaderAuthenticationResponse)) {
      throw new Error('Authentication response is rejected after retry.')
    }

    const authenticationOptions = JSON.parse(authenticationOptionsString)

    const authenticationResponse = await startAuthentication({optionsJSON: authenticationOptions})
    const authenticationResponseString = JSON.stringify(authenticationResponse)

    const retryRequest = request.clone()
    retryRequest.headers.set(this.httpHeaderAuthenticationResponse, authenticationResponseString)

    const retryResponse = fetchWithMiddlewares
      ? await fetchWithMiddlewares(retryRequest)
      : await fetch(retryRequest)
    if (
      (retryResponse.status === 401 || retryResponse.status === 403) &&
      retryResponse.headers.get(this.httpHeaderAuthenticationOptions)
    ) {
      throw new Error('Authentication response is rejected after retry.')
    }

    return [retryResponse, retryRequest]
  }
}
