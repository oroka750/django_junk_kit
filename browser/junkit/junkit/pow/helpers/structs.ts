import { InvalidArgumentError } from "./errors.js";
import { base64URLStringToBytes, bytesToBase64URLString } from "./converters.js";

export enum HashAlgorithm {
  SHA256 = 1
}


export enum PowOptionsStatus {
  TOO_OLD = 'too old',
  TOO_RECENT = 'too recent',
  READY = 'ready'
}


export class PowOptions {
  /**
   * Creates an instance of PowOptions.
   *
   * @param challenge - The challenge bytes.
   * @param nonceMinSize - The minimum allowed size of the nonce in bytes.
   * @param nonceMaxSize - The maximum allowed size of the nonce in bytes.
   * @param difficulty - The difficulty level for the PoW (How many leading 0s is required in resulted digest).
   * @param timein - The minimum delay (in seconds) before the options can be accepted in server.
   * @param timeout - The maximum lifetime (in seconds) before the options expire.
   * @param signingTime - The Unix timestamp (in seconds) when the options were signed.
   * @param algorithm - The hash algorithm used for the PoW calculation.
   * @throws {InvalidArgumentError} If any field fails validation checks.
   */
  constructor(
    public readonly challenge: Uint8Array,
    public readonly nonceMinSize: number,
    public readonly nonceMaxSize: number,
    public readonly difficulty: number,
    public readonly timein: number,
    public readonly timeout: number,
    public readonly signingTime: number,
    public readonly algorithm: HashAlgorithm,
    public readonly signature: Uint8Array,
  ) {
    if (
      !(challenge instanceof Uint8Array) ||
      !Number.isInteger(nonceMinSize) ||
      !Number.isInteger(nonceMaxSize) ||
      !Number.isInteger(difficulty) ||
      !Number.isFinite(timein) ||
      !Number.isFinite(timeout) ||
      timeout <= timein ||
      !Number.isInteger(signingTime) ||
      algorithm !== HashAlgorithm.SHA256 ||
      this.status === PowOptionsStatus.TOO_OLD
    ) {
      throw new InvalidArgumentError("PowOptions fields have invalid types or expired.");
    }
  }


  /**
   * Gets the current expiry status of the options.
   */
  get status(): PowOptionsStatus {
    const currentTime = Math.floor(Date.now() / 1000);
    const age = currentTime - this.signingTime;

    if (age < this.timein) {
      return PowOptionsStatus.TOO_RECENT
    }
    if (age > this.timeout) {
      return PowOptionsStatus.TOO_OLD
    }
    return PowOptionsStatus.READY
  }


  /**
   * Serializes the options object into a plain JSON-compatible object.
   */
  toJSON(): Record<string, any> {
    return {
      challenge: bytesToBase64URLString(this.challenge),
      nonceMinSize: this.nonceMinSize,
      nonceMaxSize: this.nonceMaxSize,
      difficulty: this.difficulty,
      timein: this.timein,
      timeout: this.timeout,
      signingTime: this.signingTime,
      algorithm: this.algorithm,
      signature: bytesToBase64URLString(this.signature),
    }
  }


  /**
   * Deserializes a JSON string or object into a PowOptions instance.
   *
   * @param value - A JSON string or plain object representing the options.
   * @throws {InvalidArgumentError} If parsing fails or fields are invalid.
   */
  static fromJSON(value: any): PowOptions {
    try{
      if (typeof value === "string") {
        value = JSON.parse(value)
      }

      return new PowOptions(
        base64URLStringToBytes(value.challenge),
        value.nonceMinSize,
        value.nonceMaxSize,
        value.difficulty,
        value.timein,
        value.timeout,
        value.signingTime,
        value.algorithm as HashAlgorithm,
        base64URLStringToBytes(value.signature),
      )
    } catch (error) {
      if (error instanceof InvalidArgumentError) {
        throw error;
      }
      throw new InvalidArgumentError("invalid PowOptions JSON.")
    }
  }


  /**
   * Ensures the options are valid by waiting if the options are too recent,
   * or throwing an error if it has expired.
   *
   * @throws {Error} If the challenge has expired.
   */
  async ensureReady() {
    switch(this.status) {
      case PowOptionsStatus.TOO_RECENT: {
        const currentTime = Math.floor(Date.now() / 1000);
        const age = currentTime - this.signingTime;

        return await new Promise<void>((resolve) => {
          const delay = (this.timein - age + 1) * 1000
          setTimeout(resolve, delay)
        })
      }

      case PowOptionsStatus.READY:
        return

      default:
        throw new Error("Expired.")
    }
  }
}


export class PowResponse {
  constructor(
    public readonly options: PowOptions,
    public readonly nonce: Uint8Array,
  ) {
    if (
      !(options instanceof PowOptions) ||
      !(nonce instanceof Uint8Array)
    ) {
      throw new InvalidArgumentError("PowResponse fields have invalid types.");
    }
  }


  toJSON(): Record<string, any> {
    return {
      options: this.options.toJSON(),
      nonce: bytesToBase64URLString(this.nonce),
    };
  }


  static fromJSON(value: any): PowResponse {
    try {
      if (typeof value === "string") {
        value = JSON.parse(value)
      }

      return new PowResponse(
        PowOptions.fromJSON(value.options),
        base64URLStringToBytes(value.nonce)
      )
    } catch (error) {
      if (error instanceof InvalidArgumentError) {
        throw error;
      }

      throw new InvalidArgumentError("Invalid PowResponse JSON.");
    }
  }
}


export enum PowRequestStatusCode {
  SUGGESTED = 200,
  EXHAUSTED = 201,
  REQUIRED = 400
}


export class PowRequest {
  constructor(
    public readonly options: PowOptions,
    public readonly status: PowRequestStatusCode,
  ) {
    if (
      !(options instanceof PowOptions) ||
      (
        status !== PowRequestStatusCode.SUGGESTED &&
        status !== PowRequestStatusCode.EXHAUSTED &&
        status !== PowRequestStatusCode.REQUIRED
      )
    ) {
      throw new InvalidArgumentError("PowRequest fields have invalid types.");
    }
  }


  toJSON(): Record<string, any> {
    return {
      options: this.options.toJSON(),
      status: this.status,
    };
  }


  static fromJSON(value: any): PowRequest {
    try {
      if (typeof value === "string") {
        value = JSON.parse(value)
      }

      if (
        typeof value !== "object" ||
        value === null ||
        Array.isArray(value)
      ) {
        throw new InvalidArgumentError("Invalid PowRequest JSON.");
      }

      return new PowRequest(
        PowOptions.fromJSON(value.options),
        value.status as PowRequestStatusCode
      )
    } catch (error) {
      if (error instanceof InvalidArgumentError) {
        throw error;
      }

      throw new InvalidArgumentError("Invalid PowRequest JSON.");
    }
  }
}


// webworker
export enum PowWorkerCommand {
  SOLVE_POW = 1
}


export interface PowWorkerRequest {
  id: string,
  command: PowWorkerCommand,
  data: unknown
}


export enum PowWorkerResponseStatus {
  SUCCESS = 1,
  ERROR = 2
}


export interface PowWorkerResponse {
  id: string,
  status: PowWorkerResponseStatus,
  data?: unknown,
  transfer?: Transferable[]
}


// webassembly
export enum SolvePowReturn{
  SUCCESS = 0,
  INVALID_ARG_NULL_ADDRESS = -1,
  INVALID_ARG_CHALLENGE_SIZE = -2,
  INVALID_ARG_NONCE_MIN_SIZE = -3,
  INVALID_ARG_NONCE_MAX_SIZE = -4,
  INVALID_ARG_DIFFICULTY = -5,
  EXCEED_MAX_ATTEMPT = -6,
  FAIL_ALLOCATION = -7,
}
