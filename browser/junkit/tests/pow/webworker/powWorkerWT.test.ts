import { describe, it, expect, beforeAll } from 'vitest'
import { PowOptions, HashAlgorithm, PowWorkerCommand, PowWorkerResponseStatus, SolvePowReturn} from '../../../webkit/pow/helpers/structs'
import { PowWorkerWorkerThreadAPI } from '../../../webkit/pow/webworker/powWorkerWT'

// Helper to verify nonce client-side using Web Crypto API
const verifyNonce = async (options: PowOptions, nonce: Uint8Array): Promise<boolean> => {
  const data = new Uint8Array(options.challenge.length + nonce.length)
  data.set(options.challenge, 0)
  data.set(nonce, options.challenge.length)

  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data))
  const requiredZeroBytes = Math.floor(options.difficulty / 8)
  const requiredZeroBits = options.difficulty % 8

  for (let i = 0; i < requiredZeroBytes; i++) {
    if (digest[i] !== 0) return false
  }

  if (requiredZeroBits > 0) {
    const remainderByte = digest[requiredZeroBytes] ?? 0
    const mask = (0xFF << (8 - requiredZeroBits)) & 0xFF
    if ((remainderByte & mask) !== 0) return false
  }

  return true
}

describe('PowWorkerWorkerThreadAPI integration', () => {
  let manager: PowWorkerWorkerThreadAPI

  beforeAll(async () => {
    manager = await PowWorkerWorkerThreadAPI.construct()
  })

  const solve = (options: PowOptions) =>
    manager.dispatch({
      id: '123',
      command: PowWorkerCommand.SOLVE_POW,
      data: JSON.stringify(options),
    })

  const createOptions = (challenge: Uint8Array, difficulty = 4) =>
    new PowOptions(
      challenge, 1, 8, difficulty, 0, 3600,
      Math.floor(Date.now() / 1000), HashAlgorithm.SHA256,
      new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])
    )

  it('should solve a simple PoW challenge', async () => {
    const option = createOptions(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]), 4)
    const response = await solve(option)

    expect(response.status).toBe(PowWorkerResponseStatus.SUCCESS)
    const nonce = response.data as Uint8Array

    expect(nonce.length).toBeGreaterThanOrEqual(option.nonceMinSize)
    expect(await verifyNonce(option, nonce)).toBe(true)
  })

  it('should return an error when difficulty is too high', async () => {
    const option = createOptions(new Uint8Array(56).fill(0), 33)
    const response = await solve(option)

    expect(response.status).toBe(PowWorkerResponseStatus.ERROR)
    expect(response.data).toBe(`c error: ${SolvePowReturn[SolvePowReturn.INVALID_ARG_DIFFICULTY]}`)
  })

  it('should solve different challenges correctly', async () => {
    const optionA = createOptions(new Uint8Array([1, 1, 1]), 8)
    const optionB = createOptions(new Uint8Array([2, 2, 2]), 8)

    const [resA, resB] = await Promise.all([solve(optionA), solve(optionB)])

    expect(resA.status).toBe(PowWorkerResponseStatus.SUCCESS)
    expect(resB.status).toBe(PowWorkerResponseStatus.SUCCESS)

    expect(await verifyNonce(optionA, resA.data as Uint8Array)).toBe(true)
    expect(await verifyNonce(optionB, resB.data as Uint8Array)).toBe(true)
  })
})
