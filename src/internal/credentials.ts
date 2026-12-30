import { snapshotIntent, type Correlation } from './issuance-intent.ts'
import { validLimit } from './issuance-decisions.ts'
import type { IssuanceDecision, IssuanceIntent } from '../types.ts'
import { validBinding, scope } from './recovery.ts'
import type { OperationId, OperationBinding, Outcome, Inspection } from '../types.ts'
import type { LedgerCommand, LedgerValues, WireReply } from './store.ts'
import { types } from 'node:util'
import { Proofs } from './proof.ts'
import type { Admission, Constraints, Proof } from '../types.ts'
import { randomBytes } from 'node:crypto'
import { denied, failure, success } from '../errors.ts'
import type { IssueResult, Result } from '../errors.ts'
import type { Binding, CredentialId, Grant, GrantId, Issued, Method, Policy } from '../types.ts'
import { exactRecord, positive, validatePolicy } from '../policy.ts'
import { copyInput, decodeSecret } from './credential-crypto.ts'
import { KeyProvider } from './key-provider.ts'
import type { KeyConfig, Source } from './key-provider.ts'
import { id, keyStamp, validSource } from './store.ts'
import type { Command, Limits, Reply, TestControls } from './store.ts'
import { WorkerClient } from './worker-client.ts'

export type Config = KeyConfig & { path: string, limits: Limits }
type Hooks = TestControls & {
  nextId?: () => string
  afterComparison?: () => Promise<void>
}

export function configuration(input: Config): Config | null {
  if (!exactRecord(input,['namespace','installation','active','sources','path','limits'])) return null
  const { namespace, installation, active, limits: l, sources, path } = input
  const base = ['queue','verify','grants','credentials','diskBytes','timeoutMs']
  // Each optional accounting dimension requires its own explicit ceiling.
  if (!l || typeof l !== 'object' || types.isProxy(l)) return null
  const ledger = Object.hasOwn(l,'pending') || Object.hasOwn(l,'terminal')
  const issuance = Object.hasOwn(l,'sourceBuckets')
  const correlated = Object.hasOwn(l,'issuanceDecisions')
  if (correlated) base.push('issuanceDecisions')
  if (ledger) base.push('pending','terminal')
  if (issuance) base.push('sourceBuckets')
  if (!exactRecord(l,base) || (ledger && (!positive(l.pending) || !positive(l.terminal))) ||
      (issuance && !positive(l.sourceBuckets))) return null
  if (correlated && (!ledger || !issuance || !validLimit(l.issuanceDecisions) ||
      !positive(l.diskBytes) || l.diskBytes < 8388608)) return null
  if (typeof path !== 'string' || typeof namespace !== 'string' ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(namespace) || !id(installation) || !positive(active) ||
      ![l.queue,l.verify,l.grants,l.credentials,l.diskBytes,l.timeoutMs].every(positive) ||
      l.timeoutMs > 2147483647 || l.diskBytes < 1048576 ||
      types.isProxy(sources) || !Array.isArray(sources) ||
      Reflect.ownKeys(sources).length !== sources.length + 1) return null
  for (let i = 0; i < sources.length; i++) {
    const item = Object.getOwnPropertyDescriptor(sources,i)?.value
    if (!exactRecord(item,['path','version']) || typeof item.path !== 'string' ||
        !positive(item.version)) return null
  }
  return structuredClone(input)
}

// Read built-in slots without relying on shadowable typed-array properties.
function view(input: Uint8Array) {
  if (!types.isUint8Array(input)) return null
  const proto = Object.getPrototypeOf(Uint8Array.prototype)
  try {
    const buffer = Reflect.get(proto,'buffer',input)
    if (types.isSharedArrayBuffer(buffer)) return null
    return new Uint8Array(buffer,Reflect.get(proto,'byteOffset',input),Reflect.get(proto,'byteLength',input))
  } catch { return null }
}

function grantResult(reply: Reply): Result<Grant> {
  if (reply.kind !== 'success') return reply
  return reply.value ? success(reply.value.grant) : failure('CORRUPT')
}

// Package-internal only. Proofs belong exclusively to this handle.
export class Credentials {
  #proofs = new Proofs()
  #keys: KeyProvider
  #client: WorkerClient
  #sourceBuckets: number | undefined
  #metering: boolean
  #limit: number
  #verifying = 0
  #closed = false
  #hooks: Hooks
  #target: { installation: string, namespace: string } | undefined

  private constructor(keys: KeyProvider, client: WorkerClient, config: Config, hooks: Hooks) {
    const { limits, installation, namespace } = config
    if (limits.issuanceDecisions !== undefined) this.#target = { installation, namespace }
    this.#keys = keys
    this.#client = client
    this.#limit = limits.verify
    this.#sourceBuckets = limits.sourceBuckets
    this.#metering = limits.pending !== undefined
    this.#hooks = hooks
    client.onStop(() => this.#invalidate())
  }

  static async open(input: Config, mode: 'provision' | 'existing', hooks: Hooks = {}, protect = false):
    Promise<Result<Credentials>> {
    const test: TestControls = {}
    if (hooks.target) test.target = hooks.target
    if (hooks.beforeLock) test.beforeLock = hooks.beforeLock
    if (hooks.clock) test.clock = hooks.clock
    if (hooks.fault) test.fault = hooks.fault
    if (hooks.barrier) test.barrier = hooks.barrier
    const config = configuration(input)
    if (!config || !['provision','existing'].includes(mode)) return failure('CONFIG')
    let keys: KeyProvider
    let protectedFiles
    try {
      if (protect) protectedFiles = config.sources.map(({ path }) => ({ path, stamp: keyStamp(path) }))
      keys = await KeyProvider.open(config)
    } catch { return failure('KEY') }
    const { namespace, installation, path, limits, active } = config
    try {
      const client = new WorkerClient({ options: {
        ...(protectedFiles && { protectedFiles }),
        namespace, installation, path, limits, active, roots: keys.checks(), provision: mode === 'provision'
      }, test })
      const ready = await client.ready()
      if (ready.kind !== 'success') {
        await client.close()
        keys.close()
        return ready
      }
      return success(new Credentials(keys,client,config,{ ...hooks }))
    } catch {
      keys.close()
      return failure('STORE')
    }
  }

  #invalidate() {
    this.#proofs.clear()
    this.#closed = true
    this.#keys.close()
  }

  get closed() { return this.#closed }

  get metrics() {
    return { maxPending: this.#client.maxPending, maxLockWaitMs: this.#client.maxLockWaitMs,
      oldestHeldMs: this.#client.oldestHeldMs, exited: this.#client.exited }
  }

  async #send(command: Exclude<Command,LedgerCommand>): Promise<Reply> {
    const r = await this.#dispatch(command)
    if (r.kind !== 'success') return r
    if (r.value && 'op' in r.value) return failure('CORRUPT')
    return success(r.value)
  }

  async #ledger<K extends LedgerCommand['op']>(command: LedgerCommand & { op: K }):
    Promise<Result<LedgerValues[K]>> {
    const r = await this.#dispatch(command)
    if (r.kind !== 'success') return r
    if (!r.value || !('op' in r.value) || r.value.op !== command.op) return failure('CORRUPT')
    return success(r.value.value) as Result<LedgerValues[K]>
  }

  async #dispatch(command: Command): Promise<WireReply> {
    if (this.#closed) return failure('CLOSED')
    const result = await this.#client.send(command)
    if (result.kind === 'failure' && (result.writeOutcome === 'unknown' ||
      ['CORRUPT','KEY','CLOCK','STORE','CLOSED'].includes(result.code))) {
      this.#invalidate()
    }
    return result
  }

  #allocate() {
    const value = this.#hooks.nextId?.() ?? randomBytes(16).toString('hex')
    if (!id(value)) throw Error('invalid identifier')
    return value
  }

  async issue(input: Policy, sourceToken?: string): Promise<IssueResult> {
    if (this.#closed) return failure('CLOSED')
    if (this.#target) return failure('CONFIG')
    return this.#issue(input,sourceToken)
  }

  async issueCorrelated(input: IssuanceIntent): Promise<IssueResult> {
    if (this.#closed) return failure('CLOSED')
    const request = this.#target && snapshotIntent(input,this.#target.installation,
      this.#target.namespace,this.#sourceBuckets)
    if (!request) return failure('CONFIG')
    return this.#issue(request.policy,request.sourceToken,request.correlation)
  }

  async reconcileIssue(input: IssuanceIntent): Promise<Result<IssuanceDecision>> {
    if (this.#closed) return failure('CLOSED')
    const request = this.#target && snapshotIntent(input,this.#target.installation,
      this.#target.namespace,this.#sourceBuckets)
    if (!request) return failure('CONFIG')
    const r = await this.#dispatch({ op:'reconcile', correlation: request.correlation })
    if (r.kind !== 'success') return r
    if (r.value && 'op' in r.value && r.value.op === 'reconcile') return success(r.value.value)
    return { kind:'failure', code:'CORRUPT', writeOutcome:'unknown' }
  }

  async #issue(input: Policy, sourceToken: string | undefined, correlation?: Correlation): Promise<IssueResult> {
    const policy = validatePolicy(input)
    if (policy.kind !== 'success' || !validSource(policy.value,sourceToken,this.#sourceBuckets) ||
        (!this.#metering && policy.value.quotaUnits !== null)) return failure('CONFIG')
    for (let attempt = 0; attempt <= 3; attempt++) {
      let gid: GrantId, cid: CredentialId
      try {
        gid = this.#allocate() as GrantId
        cid = this.#allocate() as CredentialId
      } catch { return failure('KEY') }
      const result = await this.#create(gid,cid,{ op: 'issue', grantId: gid, credentialId: cid,
        policy: policy.value, sourceToken, ...(correlation && { correlation }) })
      if (result === 'collision') continue
      if (result.kind !== 'failure') return result
      if (result.writeOutcome === 'unknown') {
        return { kind: 'failure', code: result.code, writeOutcome: 'unknown',
          recovery: { attemptedGrantId: gid, attemptedCredentialId: cid } }
      }
      return { kind: 'failure', code: result.code, writeOutcome: result.writeOutcome }
    }
    return denied('CONFLICT')
  }

  async rotate(expected: Binding): Promise<Result<Issued>> {
    if (this.#closed) return failure('CLOSED')
    const fields = ['grantId','credentialId','generation']
    if (!exactRecord(expected,fields) && !exactRecord(expected,[...fields,'expiresAt','secret'])) {
      return denied('INVALID')
    }
    const { grantId, credentialId, generation } = expected
    if (!id(grantId) || !id(credentialId) || !positive(generation)) return denied('INVALID')
    for (let attempt = 0; attempt <= 3; attempt++) {
      let replacement: CredentialId
      try { replacement = this.#allocate() as CredentialId } catch { return failure('KEY') }
      const result = await this.#create(grantId,replacement,{
        op: 'rotate', expected: { grantId,credentialId,generation }, replacement
      })
      if (result !== 'collision') return result
    }
    return denied('CONFLICT')
  }

  async #create(gid: GrantId, cid: CredentialId, command: Extract<Command,{ op: 'issue' | 'rotate' }>): Promise<Result<Issued> | 'collision'> {
    let material: Buffer
    try { material = this.#keys.prepare(gid,cid) } catch { return failure('KEY') }
    try {
      const reply = await this.#dispatch(command)
      if (reply.kind !== 'success') return reply
      if (reply.value && 'op' in reply.value && reply.value.op === 'collision') return 'collision'
      const grant = reply.value && 'grant' in reply.value && reply.value.grant
      if (!grant || grant.grantId !== gid || grant.credentialId !== cid) {
        return { kind: 'failure', code: 'CORRUPT', writeOutcome: 'unknown' }
      }
      return success(Object.freeze({ grantId: gid, credentialId: cid, generation: grant.generation,
        expiresAt: grant.expiresAt, secret: material.toString('base64url') }))
    } finally { material.fill(0) }
  }

  async inspect(grantId: GrantId): Promise<Result<Grant & Inspection>> {
    if (!id(grantId)) return denied('INVALID')
    const r = await this.#send({ op: 'inspect', grantId })
    if (r.kind !== 'success') return r
    if (!r.value?.balance) return failure('CORRUPT')
    const { grant, balance, now } = r.value
    const state: Inspection['state'] = grant.revoked ? 'revoked' : !grant.credentialId ? 'retired' :
      grant.expiresAt !== null && now >= grant.expiresAt ? 'expired' : 'active'
    return success(Object.freeze({ ...grant, ...balance, state }))
  }

  async retire(command: Extract<Command,{ op: 'revokeCredential' | 'revokeGrant' }>): Promise<Result<boolean>> {
    if (!id(command.op === 'revokeGrant' ? command.grantId : command.credentialId)) return denied('INVALID')
    const result = await this.#send(command)
    if (result.kind !== 'success') return result
    return success(result.value!.changed!)
  }

  async revokeGrant(grantId: GrantId) {
    if (!id(grantId)) return denied('INVALID')
    return grantResult(await this.#send({ op: 'revokeGrant', grantId }))
  }

  async revokeCredential(credentialId: CredentialId) {
    if (!id(credentialId)) return denied('INVALID')
    return grantResult(await this.#send({ op: 'revokeCredential', credentialId }))
  }

  async validateCredential(cid: CredentialId, text: string) {
    const decoded = decodeSecret(text)
    if (!decoded) return denied('INVALID')
    return this.#compare(cid,decoded,'direct')
  }

  async verifyHmacSha256(cid: CredentialId, message: Uint8Array, tag: Uint8Array) {
    const raw = view(message), mac = view(tag)
    if (!raw || !mac || raw.length > 8192 || mac.length !== 32) return denied('INVALID')
    const data = copyInput(raw,false)!
    const signature = copyInput(mac,true)!
    return this.#compare(cid,signature,'hmacSha256',data)
  }

  async #compare<M extends Method>(credentialId: CredentialId, input: Buffer, method: M, message?: Buffer): Promise<Result<Proof<M>>> {
    this.#verifying++
    try {
      if (!id(credentialId)) return denied('INVALID')
      if (this.#verifying > this.#limit) return failure('CAPACITY')
      const read = await this.#send({ op: 'lookup', credentialId })
      if (read.kind !== 'success') return read
      if (!read.value?.version) return denied('INVALID')
      const { grantId, generation } = read.value.grant
      const pin = { grantId, credentialId, generation, version: read.value.version }
      if (!this.#keys.verify(pin,input,message)) return denied('INVALID')
      await this.#hooks.afterComparison?.()
      const checked = await this.#send({ op: 'confirm', pin })
      if (checked.kind !== 'success') return checked
      if (!checked.value) return failure('CORRUPT')
      if (this.#closed) return { kind: 'failure', code: 'CLOSED', writeOutcome: 'unknown' }
      return success(this.#proofs.mint(pin,method,checked.value.now))
    } catch { return failure('KEY') } finally {
      input.fill(0)
      message?.fill(0)
      this.#verifying--
    }
  }

  #consume(proof: Proof, input: Constraints) {
    const facts = this.#proofs.take(proof)
    if (this.#closed) return failure('CLOSED')
    if (!facts || !exactRecord(input,['requiredMethod','notAfter'])) return denied('INVALID')
    const { requiredMethod, notAfter } = input
    if (requiredMethod !== facts.method) return denied('INVALID')
    if (notAfter !== null && notAfter !== 0 && !positive(notAfter)) return failure('CONFIG')
    return success({ facts, constraints: { requiredMethod, notAfter } })
  }

  async reserve(proof: Proof, input: Constraints, operationId: OperationId, opaqueScope: string, units: number) {
    const decision = this.#consume(proof,input)
    if (decision.kind !== 'success') return decision
    if (!id(operationId) || !scope(opaqueScope) || !positive(units)) return denied('INVALID')
    if (!this.#metering) return failure('CONFIG')
    const r = await this.#ledger({ op: 'reserve', ...decision.value, operationId, opaqueScope, units })
    if (r.kind === 'success' && this.#closed) {
      return { kind: 'failure', code: 'CLOSED', writeOutcome: 'unknown' } as const
    }
    return r
  }

  async lookup(operationId: OperationId) {
    if (!id(operationId)) return denied('INVALID')
    return this.#ledger({ op: 'find', operationId })
  }

  async pending(cursor: OperationId | null, size: number) {
    if ((cursor !== null && !id(cursor)) || !positive(size) || size > 100) return denied('INVALID')
    return this.#ledger({ op: 'pending', cursor, size })
  }

  async settle(operationId: OperationId, binding: OperationBinding, outcome: Outcome) {
    if (!id(operationId) || !validBinding(binding) ||
        (outcome !== 'committed' && outcome !== 'aborted')) return denied('INVALID')
    return this.#ledger({ op: 'settle', operationId, binding: { ...binding }, outcome })
  }

  async admit(proof: Proof, input: Constraints): Promise<Result<Admission>> {
    const decision = this.#consume(proof,input)
    if (decision.kind !== 'success') return decision
    const { facts } = decision.value
    const reply = await this.#send({ op: 'admit', ...decision.value })
    if (reply.kind !== 'success') return reply
    if (!reply.value) return failure('CORRUPT')
    if (this.#closed) return { kind: 'failure', code: 'CLOSED', writeOutcome: 'unknown' }
    const { grantId, credentialId, generation } = facts.pin
    return success(Object.freeze({ grantId, credentialId, generation, admittedAt: reply.value.now }))
  }

  // Offline maintenance. A successful change invalidates this instance and stale peers.
  async switchRoot(source: Source) {
    if (this.#closed) return failure('CLOSED')
    try {
      if (!exactRecord(source,['version','path']) || typeof source.path !== 'string') return denied('INVALID')
      const root = await this.#keys.candidate(source)
      const result = await this.#send({ op: 'switch', root })
      if (result.kind === 'success') await this.close()
      return result
    } catch { return failure('KEY') }
  }

  async retireRoot(version: number) {
    if (!positive(version)) return denied('INVALID')
    const result = await this.#send({ op: 'retire', version })
    if (result.kind === 'success') await this.close()
    return result
  }

  async close() {
    this.#invalidate()
    return this.#client.close()
  }
}
