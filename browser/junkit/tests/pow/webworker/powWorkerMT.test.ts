import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PowWorkerMainThreadAPI } from '../../../webkit/pow/webworker/powWorkerMT';
import { PowOptions, PowWorkerResponseStatus, type PowWorkerResponse } from '../../../webkit/pow/helpers/structs';

describe('PowWorkerMainThreadAPI', () => {
  // init mocks
  let worker: Worker;
  let postMessage: ReturnType<typeof vi.fn>;
  let frontend: PowWorkerMainThreadAPI;

  const optionsJSON = {
    challenge: 'test-challenge',
    difficulty: 3,
  };

  const options = {
    toJSON: vi.fn(() => optionsJSON),
    ensureReady: vi.fn().mockResolvedValue(undefined),
  } as unknown as PowOptions;

  const emitMessage = (response: PowWorkerResponse) => {
    worker.onmessage?.({
      data: response,
    } as MessageEvent<PowWorkerResponse>);
  };

  beforeEach(() => {
    postMessage = vi.fn();

    worker = {
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage,
    } as unknown as Worker;

    frontend = new PowWorkerMainThreadAPI(worker);
    vi.clearAllMocks();
  });

  it('resolves the matching promise', async () => {
    const promise = frontend.solvePow(options);
    const request = postMessage.mock.calls[0]?.[0];

    const nonce = new Uint8Array([1, 2, 3]);

    emitMessage({
      id: request.id,
      status: PowWorkerResponseStatus.SUCCESS,
      data: nonce,
    });

    await expect(promise).resolves.toEqual(nonce);
  });

  it('rejects on Worker error response', async () => {
    const promise = frontend.solvePow(options);
    const request = postMessage.mock.calls[0]?.[0];

    emitMessage({
      id: request.id,
      status: PowWorkerResponseStatus.ERROR,
      data: 'PoW failed',
    });

    await expect(promise).rejects.toThrow('PoW failed');
  });

  it('matches concurrent requests by ID', async () => {
    const a = frontend.solvePow(options);
    const b = frontend.solvePow(options);

    const requestA = postMessage.mock.calls[0]?.[0];
    const requestB = postMessage.mock.calls[1]?.[0];

    emitMessage({
      id: requestB.id,
      status: PowWorkerResponseStatus.SUCCESS,
      data: new Uint8Array([2]),
    });

    emitMessage({
      id: requestA.id,
      status: PowWorkerResponseStatus.SUCCESS,
      data: new Uint8Array([1]),
    });

    await expect(a).resolves.toEqual(new Uint8Array([1]));
    await expect(b).resolves.toEqual(new Uint8Array([2]));
  });
});
