/// <reference lib="webworker" />

import { type PowWorkerRequest } from "../helpers/structs.js"
import { PowWorkerWorkerThreadAPI } from "./powWorkerWT.js"


const api: PowWorkerWorkerThreadAPI = await PowWorkerWorkerThreadAPI.construct()

self.onmessage = async (event: MessageEvent<PowWorkerRequest>) => {
  const response = await api.dispatch(event.data)
  self.postMessage(
    response,
    response.transfer ?? []
  )
}
