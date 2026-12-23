import { SolvePowReturn } from "../helpers/structs.js";

export interface PowModule {
  _solve_pow(
    challengePtr: number,
    challengeSize: number,
    nonceMinSize: number,
    nonceMaxSize: number,
    difficulty: number,
    outDataPtrPtr: number,
    outSizePtr: number
  ): SolvePowReturn;
  _malloc(size: number): number;
  _free(ptr: number): void;
  getValue(ptr: number, type: string): number;
  HEAPU8: Uint8Array;
}

export interface InitPowModuleArg {
  // Varies depending on how Glue Code is generated via emscripten.
  // below is confirmed initPowModule accepts actually.
  wasmBinary?: Uint8Array;
}

declare function initPowModule(
  moduleArg?: InitPowModuleArg
): Promise<PowModule>;

export default initPowModule;
