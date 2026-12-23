import { PowOptions, PowWorkerCommand, PowWorkerResponseStatus, SolvePowReturn, type PowWorkerRequest, type PowWorkerResponse } from "../helpers/structs.js";
import initPowModule, { type PowModule } from "../webassembly/initPowModule.js";


export class PowWorkerWorkerThreadAPI {
  /**
   * Exported for testing purposes: Not intended for use outside the worker thread.
   *
   * Houses worker methods (methods to be executed within worker thread).
   * All worker methods must take PowWorkerRequest and return PowWorkerResponse.
   */
  private constructor(
    private wasmModule: PowModule
  ) {}

  static async construct(
    wasmModule: PowModule | null = null
  ) {
    if (!wasmModule) wasmModule = await initPowModule()
    return new PowWorkerWorkerThreadAPI(wasmModule)
  }

  async solvePow(
    request: PowWorkerRequest
  ): Promise<PowWorkerResponse> {
    // Parse request
    const options = PowOptions.fromJSON(request.data)

    // Init variables
    let nonce: Uint8Array | null = null
    let challengePtr: number = 0;
    let outDataPtrPtr: number = 0;
    let outDataSizePtr: number = 0;
    let resultPtr: number = 0;

    try {
      // Allocate memory
      challengePtr = this.wasmModule._malloc(options.challenge.length);
      this.wasmModule.HEAPU8.set(options.challenge, challengePtr);
      outDataPtrPtr = this.wasmModule._malloc(4);
      outDataSizePtr = this.wasmModule._malloc(4);

      // Run pow
      const solvePowReturn = this.wasmModule._solve_pow(challengePtr, options.challenge.length, options.nonceMinSize, options.nonceMaxSize, options.difficulty, outDataPtrPtr, outDataSizePtr);
      if (solvePowReturn !== SolvePowReturn.SUCCESS) throw new Error(`c error: ${SolvePowReturn[solvePowReturn]}`);

      // Extract nonce
      resultPtr = this.wasmModule.getValue(outDataPtrPtr, 'i32');
      const resultSize = this.wasmModule.getValue(outDataSizePtr, 'i32');
      nonce = new Uint8Array(this.wasmModule.HEAPU8.buffer, resultPtr + options.challenge.length, resultSize - options.challenge.length).slice();

    } finally {
      // Free memory
      this.wasmModule._free(challengePtr);
      this.wasmModule._free(outDataPtrPtr);
      this.wasmModule._free(outDataSizePtr);
      this.wasmModule._free(resultPtr);
    }

    if (!nonce) {
      throw new Error('Failed pow.')
    }

    // construct response
    return {
      id: request.id,
      status: PowWorkerResponseStatus.SUCCESS,
      data: nonce,
      transfer: [nonce.buffer]
    }
  }


  async dispatch(
    request: PowWorkerRequest
  ): Promise<PowWorkerResponse> {
    try {
      switch (request.command) {
        case PowWorkerCommand.SOLVE_POW:
          return await this.solvePow(request)

        default:
          throw new Error('Unknown command.')
      }

    } catch (error) {
      return {
        id: request.id,
        status: PowWorkerResponseStatus.ERROR,
        data: error instanceof Error
          ? error.message
          : String(error)
      }
    }
  }
}
