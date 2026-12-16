import { AbstractBaseMiddleware } from '../structs'
import { PowRequest, PowRequestStatusCode, PowResponse } from './helpers/structs'
import { PowWorkerMainThreadAPI } from './webworker/powWorkerMT'

export class PowMiddleware extends AbstractBaseMiddleware {
  constructor(
    readonly httpHeaderPowRequest: string = "X-Pow-Request",
    readonly httpHeaderPowResponse: string = "X-Pow-Response",
    readonly lsKeyCurrentPowResponse: string = "currentPowResponse",
    readonly lsKeyNextPowResponse: string = "nextPowResponse",
  ) {
    super()
  }

  private readonly workerAPI = new PowWorkerMainThreadAPI()
  private readonly supportsWebLocks: boolean = typeof navigator !== "undefined" && typeof navigator.locks?.request === "function"
  private readonly storage: Storage = this.supportsWebLocks ? localStorage : sessionStorage

  // ------------------------------------------
  // Adaptor Properties / Methods
  // ------------------------------------------

  protected rotations: number = 0
  protected rotationsLocal: Promise<void> = Promise.resolve()
  protected signalStatusUpdate(): void {}

  // ------------------------------------------
  // Private Methods
  // ------------------------------------------

  private async rotatePowResponse(
    powRequest: PowRequest,
    sentPowResponse: string | null = null
  ): Promise<void> {
    const rotatePowResponse = async () => {
      const getPowResponse = async (key: string): Promise<PowResponse | null> => {
        const rawPowResponse = this.storage.getItem(key)
        if (!rawPowResponse) return null

        try {
          const powResponse = PowResponse.fromJSON(rawPowResponse)
          await powResponse.options.ensureReady()
          return powResponse

        } catch (error) {
          console.log(`Discarding invalid ${key}:`, error)
          this.storage.removeItem(key)
          return null
        }
      }

      // Get storage entries.
      let nextPowResponse: PowResponse | null = await getPowResponse(this.lsKeyNextPowResponse)
      let currentPowResponse: PowResponse | null = await getPowResponse(this.lsKeyCurrentPowResponse)

      // Prevent wasting valid powResponse generated in same/other tabs concurrently.
      if (
        (currentPowResponse && JSON.stringify(currentPowResponse) !== sentPowResponse)
        || (nextPowResponse && powRequest.status !== PowRequestStatusCode.REQUIRED)
      ) {
        return
      }

      // Start rotation.
      if (!nextPowResponse) {
        const nonce = await this.workerAPI.solvePow(powRequest.options)
        nextPowResponse = new PowResponse(powRequest.options, nonce)
      }

      if (!currentPowResponse || powRequest.status === PowRequestStatusCode.REQUIRED) {
        this.storage.setItem(this.lsKeyCurrentPowResponse, JSON.stringify(nextPowResponse))
        this.storage.removeItem(this.lsKeyNextPowResponse)
        return
      } else {
        this.storage.setItem(this.lsKeyNextPowResponse, JSON.stringify(nextPowResponse))
        return
      }
    }

    try {
      this.rotations++
      this.signalStatusUpdate()

      if (this.supportsWebLocks) {
        await navigator.locks.request("pow:rotate", rotatePowResponse)

      } else {
        const rotation = this.rotationsLocal.then(rotatePowResponse)

        this.rotationsLocal = rotation.then(
          () => undefined,
          () => undefined,
        )

        await rotation

      }
    } finally {
      this.rotations--
      this.signalStatusUpdate()
    }
  }

  private async isPowRequiredResponse(response: Response): Promise<boolean> {
    if (response.status !== 403) return false

    const body: unknown = await response.clone().json().catch(() => null)
    return (
      typeof body === 'object'
      && body !== null
      && 'error' in body
      && body.error === 'pow required'
    )
  }

  // ------------------------------------------
  // Public Methods
  // ------------------------------------------

  override async processRequest(request: Request): Promise<Request> {
    const powResponse = this.storage.getItem(this.lsKeyCurrentPowResponse)
    if (powResponse) {
      request.headers.set(this.httpHeaderPowResponse, powResponse)
    } else {
      request.headers.delete(this.httpHeaderPowResponse)
    }

    return request
  }

  override async processResponse(
    response: Response,
    request: Request,
  ): Promise<[Response, Request]> {
    const maxRetries = 3;

    if (!response.headers.has(this.httpHeaderPowRequest)) {
      return [response, request];
    }

    let powRequest = PowRequest.fromJSON(response.headers.get(this.httpHeaderPowRequest));
    let sentPowResponse = request.headers.get(this.httpHeaderPowResponse);
    let retryCount = 0

    while (
      await this.isPowRequiredResponse(response) &&
      powRequest.status === PowRequestStatusCode.REQUIRED &&
      retryCount < maxRetries
    ) {
      retryCount++;

      await this.rotatePowResponse(powRequest, sentPowResponse);

      request = await this.processRequest(request);
      response = await fetch(request.clone());

      if (!response.headers.has(this.httpHeaderPowRequest)) {
        break;
      }

      powRequest = PowRequest.fromJSON(response.headers.get(this.httpHeaderPowRequest));
      sentPowResponse = request.headers.get(this.httpHeaderPowResponse);
    }

    if (
      await this.isPowRequiredResponse(response) &&
      response.headers.has(this.httpHeaderPowRequest) &&
      powRequest.status === PowRequestStatusCode.REQUIRED
    ) {
      await this.rotatePowResponse(powRequest, sentPowResponse);
      throw new Error(`PoW response was rejected after ${retryCount} retries.`);
    }

    if (response.headers.has(this.httpHeaderPowRequest)) {
      this.rotatePowResponse(powRequest, sentPowResponse).catch(error => {
        console.warn('Background PoW rotation failed:', error);
      });
    }

    return [response, request];
  }
}