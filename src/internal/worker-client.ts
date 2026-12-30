import { exactRecord } from '../policy.ts'
import { freezeDecision } from './issuance-intent.ts'
import { isDeepStrictEqual } from 'node:util'
import { freezeLedger } from './recovery.ts'
import { Worker } from 'node:worker_threads'
import { failure } from '../errors.ts'
import { freezeGrant, requireState } from './store.ts'
import type { Command, WireReply, Response, Startup } from './store.ts'

type Entry = { command: Command | null, finish: (reply: WireReply) => void, timer: NodeJS.Timeout }

export class WorkerClient {
  #worker: Worker
  #reconciling = false
  #pending = new Map<number, Entry>()
  #sequence = 0
  #closed = false
  #limit: number
  #timeout: number
  #ready: Promise<WireReply>
  #exited: Promise<void>
  #listener?: () => void
  #oldest: number | null = null
  get oldestHeldMs() { return this.#oldest === null ? 0 : Math.max(0,Date.now() - this.#oldest) }

  onStop(listener: () => void) {
    this.#listener = listener
    if (this.#closed) listener()
  }

  maxPending = 0
  maxLockWaitMs = 0
  exited = false

  constructor(startup: Startup) {
    // KeyProvider.prepare uses this same per-handle root. A root switch
    // closes the handle, so a verification-only root is never a valid reply.
    const preparationVersion = startup.options.active
    this.#limit = startup.options.limits.queue
    this.#timeout = startup.options.limits.timeoutMs
    this.#worker = new Worker(new URL('./sqlite-worker.ts', import.meta.url), {
      workerData: startup, env: {}, execArgv: []
    })
    this.#ready = this.#track(0,null)
    this.#exited = new Promise(resolve => this.#worker.once('exit', () => {
      this.exited = true
      this.#stop()
      resolve()
    }))
    this.#worker.on('error', () => this.#stop())
    this.#worker.on('messageerror', () => this.#stop())
    this.#worker.on('message', (reply: Response) => {
      if (!reply || typeof reply !== 'object') return this.#stop()
      const { op, id, result, waitMs, oldest } = reply
      const entry = this.#pending.get(id)
      if (!entry || op !== (entry.command?.op ?? 'ready')) return this.#stop()
      try {
        requireState(Number.isFinite(waitMs) && waitMs >= 0)
        this.maxLockWaitMs = Math.max(waitMs,this.maxLockWaitMs)
        if (oldest !== undefined) {
          requireState(oldest === null || (Number.isSafeInteger(oldest) && oldest >= 0))
          this.#oldest = oldest
        }
        const correlated = entry.command?.op === 'reconcile' ||
          (entry.command?.op === 'issue' && entry.command.correlation !== undefined)
        if (correlated) {
          requireState(exactRecord(reply,['op','id','result','waitMs','oldest']) &&
            oldest !== undefined)
          if (result.kind === 'success') requireState(exactRecord(result,['kind','value']))
          else if (result.kind === 'failure') {
            requireState(exactRecord(result,['kind','code','writeOutcome']) &&
              ['KEY','CONFIG','STORE','CORRUPT','CAPACITY','BUSY','CLOCK','CLOSED'].includes(result.code) &&
              ['none','rolledBack','unknown'].includes(result.writeOutcome))
          } else requireState(result.kind === 'denied' &&
            (result.reason === 'CONFLICT' || result.reason === 'ISSUANCE_LIMIT') &&
            exactRecord(result,result.reason === 'ISSUANCE_LIMIT' && result.retryAt !== undefined
              ? ['kind','reason','retryAt'] : ['kind','reason']))
        }
        if (result.kind === 'success') {
          const data = result.value
          const empty = ['ready','switch','retire','close'].includes(op)
          requireState(empty === (data === null))
          const command = entry.command
          if (command?.op === 'reconcile') {
            requireState(data && 'op' in data && data.op === 'reconcile' &&
              exactRecord(data,['op','correlation','value']) &&
              isDeepStrictEqual(data.correlation,command.correlation))
            freezeDecision(data.value)
          } else if (data && 'op' in data && data.op === 'collision') {
            requireState((op === 'issue' || op === 'rotate') && exactRecord(data,['op']))
          } else if (command?.op === 'reserve' || command?.op === 'pending' ||
              command?.op === 'find' || command?.op === 'settle') {
            requireState(data && 'op' in data && data.op !== 'reconcile')
            freezeLedger(command,data)
          } else if (data) {
            requireState('grant' in data)
            if (command?.op === 'revokeGrant' || command?.op === 'revokeCredential') {
              requireState(typeof data.changed === 'boolean' && (command.op === 'revokeGrant'
                ? data.grant.grantId === command.grantId && data.grant.revoked
                : data.grant.credentialId !== command.credentialId))
            }
            if (command?.op === 'inspect') {
              const b = data.balance
              requireState(data.grant.grantId === command.grantId && b && b.held >= 0 && b.consumed >= 0 &&
                Number.isSafeInteger(b.held) && Number.isSafeInteger(b.consumed) &&
                Number.isSafeInteger(b.held + b.consumed))
              Object.freeze(b)
            }
            if (command?.op === 'issue' || command?.op === 'rotate') {
              requireState(data.version === preparationVersion)
            }
            if (correlated) requireState(exactRecord(data,['grant','version','now']))
            data.grant = freezeGrant(data.grant)
            requireState(Number.isSafeInteger(data.now) && data.now >= 0)
            const c = entry.command
            if (c?.op === 'issue') {
              requireState(data.grant.grantId === c.grantId && data.grant.credentialId === c.credentialId &&
                data.grant.generation === 1 && !data.grant.revoked && data.grant.createdAt === data.now &&
                isDeepStrictEqual(data.grant.policy,c.policy))
            }
            if (c?.op === 'confirm' || c?.op === 'admit') {
              const pin = c.op === 'confirm' ? c.pin : c.facts.pin
              requireState(data.grant.grantId === pin.grantId && data.grant.credentialId === pin.credentialId
                && data.grant.generation === pin.generation && data.version === pin.version)
            }
            Object.freeze(data)
          }
        } else if (result.kind === 'denied' && result.reason === 'ISSUANCE_LIMIT') {
          requireState(entry.command?.op === 'issue' && entry.command.policy.issuance !== null &&
            (result.retryAt === undefined || (Number.isSafeInteger(result.retryAt) && result.retryAt > 0)))
        } else if (result.kind === 'denied' && result.reason === 'RATE_LIMIT') {
          requireState(op === 'confirm' && Number.isSafeInteger(result.retryAt))
        } else requireState(result.kind === 'denied' || result.kind === 'failure')
        Object.freeze(result)
      } catch {
        return this.#stop()
      }
      entry.finish(result)
      if (result.kind === 'failure' && (result.writeOutcome === 'unknown' ||
        ['KEY','CORRUPT','STORE','CLOCK'].includes(result.code))) this.#stop()
    })
  }

  #track(id: number, command: Command | null): Promise<WireReply> {
    return new Promise(resolve => {
      const timer = setTimeout(() => this.#stop(), this.#timeout)
      this.#pending.set(id, { timer, command, finish: result => {
        clearTimeout(timer)
        if (command?.op === 'reconcile') this.#reconciling = false
        this.#pending.delete(id)
        resolve(result)
      } })
    })
  }

  #stop() {
    this.#listener?.()
    this.#closed = true
    for (const [id, entry] of this.#pending) {
      const read = id === 0 || ['inspect','find','lookup','pending'].includes(entry.command!.op)
      entry.finish(read ? failure('STORE') : { kind: 'failure', code: 'STORE', writeOutcome: 'unknown' })
    }
    if (!this.exited) void this.#worker.terminate()
  }

  ready() { return this.#ready }

  send(command: Command): Promise<WireReply> {
    if (this.#closed) return Promise.resolve(failure('CLOSED'))
    // Ordinary work cannot consume the recovery read or administrative slots.
    const priority = ['revokeGrant','revokeCredential','retire','settle'].includes(command.op) ? 2 :
      ['find','pending'].includes(command.op) ? 1 : 0
    const used = this.#pending.size - Number(this.#reconciling)
    if (command.op === 'reconcile') {
      if (this.#reconciling) return Promise.resolve(failure('CAPACITY'))
      this.#reconciling = true
    } else if (command.op !== 'close' && used >= this.#limit + priority) {
      return Promise.resolve(failure('CAPACITY'))
    }
    const id = ++this.#sequence
    const pending = this.#track(id,command)
    this.maxPending = Math.max(this.maxPending,this.#pending.size)
    try {
      this.#worker.postMessage({ id, command, deadline: performance.now() + this.#timeout })
    } catch {
      this.#pending.get(id)?.finish(failure('STORE'))
      this.#stop()
    }
    return pending
  }

  async close(): Promise<WireReply> {
    const drained = this.#closed ? Promise.resolve(failure('CLOSED')) : this.send({ op: 'close' })
    this.#closed = true
    const result = await drained
    // Native I/O can delay actual exit even after terminate was requested.
    // Never report a successful drain without the worker exit event.
    return new Promise(resolve => {
      const timer = setTimeout(() => {
        this.#stop()
        resolve({ kind: 'failure', code: 'STORE', writeOutcome: 'unknown' })
      },this.#timeout)
      void this.#exited.then(() => {
        clearTimeout(timer)
        resolve(result)
      })
    })
  }
}
