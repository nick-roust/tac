import { parentPort, workerData } from 'node:worker_threads'
import { classify, connect } from './sqlite.ts'
import { failure, success } from '../errors.ts'
import type { Request } from './store.ts'

const port = parentPort!
try {
  const store = connect(workerData)
  let stopped = false
  port.on('message', (request: Request) => {
    if (stopped) return
    const response = store.run(request)
    // Drop the transport reference. Responses never echo the source token.
    if (request.command.op === 'issue') {
      request.command.sourceToken = undefined
      delete request.command.correlation
    }
    const r = response.result
    const terminal = request.command.op === 'close' || (r.kind === 'failure' &&
      (r.writeOutcome === 'unknown' || ['KEY','STORE','CLOCK','CORRUPT'].includes(r.code)))
    if (terminal) {
      stopped = true
      store.close()
    }
    port.postMessage(response)
    if (terminal) port.close()
  })
  port.postMessage({ op: 'ready', id: 0, result: success(null), waitMs: 0, oldest: store.oldest })
} catch (error) {
  port.postMessage({ op: 'ready', id: 0, result: failure(classify(error)), waitMs: 0 })
  port.close()
}
