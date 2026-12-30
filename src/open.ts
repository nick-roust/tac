import { resolve } from 'node:path'
import { types } from 'node:util'
import { failure, success } from './errors.ts'
import type { IssueResult, Result } from './errors.ts'
import type { OpenTacOptions, Tac } from './types.ts'
import { exactRecord } from './policy.ts'
import { configuration, Credentials } from './internal/credentials.ts'
import { instrument } from './internal/metrics.ts'

function freeze<T>(value: T): T {
  if (value && (typeof value === 'object' || typeof value === 'function')) {
    for (const item of Object.values(value)) freeze(item)
    Object.freeze(value)
  }
  return value
}

function local(path: string) {
  return typeof path === 'string' && path !== '/' && path.length <= 4096 &&
    !path.includes('\0') && resolve(path) === path && Buffer.from(path).toString() === path
}

function parse(input: OpenTacOptions) {
  const fields = ['queue','verify','grants','credentials','diskBytes','timeoutMs','pending','terminal','sourceBuckets']
  if (!exactRecord(input,['store','keys','clock','namespace','bounds']) || input.clock !== 'system' ||
      !exactRecord(input.store,['path','installation','mode']) ||
      !exactRecord(input.keys,['active','sources']) ||
      (!exactRecord(input.bounds,fields) && !exactRecord(input.bounds,[...fields,'issuanceDecisions']))) return
  const { path, installation, mode } = input.store
  const { sources, active } = input.keys
  if ((mode !== 'existing' && mode !== 'provision') || !local(path) ||
      types.isProxy(sources) || !Array.isArray(sources) || Object.getPrototypeOf(sources) !== Array.prototype ||
      sources.length < 1 || sources.length > 64 || (mode === 'provision' && sources.length !== 1) ||
      typeof input.bounds.queue !== 'number' || input.bounds.queue > Number.MAX_SAFE_INTEGER - 3) return
  const paths = new Set(['','-wal','-shm','-journal'].map(suffix => path + suffix))
  const versions = new Set<number>()
  for (let i = 0; i < sources.length; i++) {
    const desc = Object.getOwnPropertyDescriptor(sources,i)
    if (!desc?.enumerable || !Object.hasOwn(desc,'value')) return
    const item = desc.value
    if (!exactRecord(item,['path','version']) || typeof item.path !== 'string' || !local(item.path) ||
        typeof item.version !== 'number' || paths.has(item.path) || versions.has(item.version)) return
    paths.add(item.path)
    versions.add(item.version)
  }
  if (!versions.has(active)) return
  const config = configuration({ path, installation, sources, active, namespace: input.namespace, limits: input.bounds })
  if (config) return freeze({ config, mode })
}

type Decision = Result<unknown> | IssueResult
type Action = 'issue' | 'write' | 'read' | 'recovery' | 'settle' | 'reconcile'

function compose(h: Credentials): Tac {
  let closing = false
  let inflight = 0
  let drained: (() => void) | undefined
  let uncertain = false

  function run(action: 'issue', work: () => Promise<IssueResult>): Promise<IssueResult>
  function run<T>(action: Exclude<Action,'issue'>, work: () => Promise<Result<T>>): Promise<Result<T>>
  async function run(action: Action, work: () => Promise<Decision>): Promise<Decision> {
    if (closing || h.closed) return freeze(failure('CLOSED'))
    inflight++
    try {
      let result = await work()
      if (result.kind === 'success' && (closing || h.closed)) {
        // The transaction may already be durable. Never disclose a late secret.
        const lost = { kind: 'failure', code: 'CLOSED', writeOutcome: 'unknown' } as const
        if (action === 'issue') {
          const { grantId, credentialId } = result.value as import('./types.ts').Issued
          result = { ...lost, recovery: { attemptedGrantId: grantId, attemptedCredentialId: credentialId } }
        } else result = action === 'read' || action === 'recovery' ? failure('CLOSED') : lost
      }
      if (result.kind === 'failure') {
        if (result.writeOutcome === 'unknown') uncertain = true
        if (!h.closed && ['KEY','STORE','CORRUPT','CLOCK'].includes(result.code)) void h.close()
      }
      record(result,action === 'recovery' || action === 'settle' || action === 'reconcile')
      return freeze(result)
    } finally {
      if (--inflight === 0) drained?.()
    }
  }

  const root: Tac = {
    admin: {
      issueCorrelated: intent => run('issue',() => h.issueCorrelated(intent)),
      reconcileIssue: intent => run('reconcile',() => h.reconcileIssue(intent)),
      issue: (policy,source) => run('issue',() => h.issue(policy,source)),
      rotate: (grantId,credentialId,generation) => run('write',() => h.rotate({ grantId,credentialId,generation })),
      revokeCredential: credentialId => run('write',async () => {
        const r = await h.retire({ op: 'revokeCredential', credentialId })
        return r.kind === 'success' ? success(r.value ? 'retired' as const : 'alreadyRetired' as const) : r
      }),
      revokeGrant: grantId => run('write',async () => {
        const r = await h.retire({ op: 'revokeGrant', grantId })
        return r.kind === 'success' ? success(r.value ? 'revoked' as const : 'alreadyRevoked' as const) : r
      }),
      inspect: id => run('read',async () => {
        const r = await h.inspect(id)
        if (r.kind !== 'success') return r
        const { credentialId, generation, expiresAt, state, consumed, held } = r.value
        return success({ credentialId, generation, expiresAt, state, consumed, held })
      })
    },
    verifier: {
      validateCredential: (id,secret) => run('write',() => h.validateCredential(id,secret)),
      verifyHmacSha256: (id,bytes,tag) => run('write',() => h.verifyHmacSha256(id,bytes,tag))
    },
    access: {
      admit: (proof,constraints) => run('write',() => h.admit(proof,constraints)),
      reserve: (proof,constraints,id,scope,units) =>
        run('write',() => h.reserve(proof,constraints,id,scope,units))
    },
    recovery: {
      lookup: id => run('recovery',() => h.lookup(id)),
      pending: (cursor,size) => run('recovery',() => h.pending(cursor,size)),
      settle: (id,binding,outcome) => run('settle',() => h.settle(id,binding,outcome))
    },
    lifecycle: {
      close: async () => {
        if (closing) return freeze(failure('CLOSED'))
        closing = true
        const done = inflight ? new Promise<void>(resolve => { drained = resolve }) : undefined
        const result = await h.close()
        await done
        if (uncertain) return freeze({ kind: 'failure', code: 'CLOSED', writeOutcome: 'unknown' } as const)
        return freeze(result.kind === 'success' ? success(undefined) : result)
      }
    }
  }
  const record = instrument(root,() => h.metrics)
  return freeze(root)
}

export async function openTac(options: OpenTacOptions): Promise<Result<Tac>> {
  let parsed
  try { parsed = parse(options) } catch { return freeze(failure('CONFIG')) }
  if (!parsed) return freeze(failure('CONFIG'))
  const opened = await Credentials.open(parsed.config,parsed.mode,{},true)
  return freeze(opened.kind === 'success' ? success(compose(opened.value)) : opened)
}
