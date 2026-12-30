import { createHmac, timingSafeEqual } from 'node:crypto'
import { constants, open, lstat, realpath } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { positive } from '../policy.ts'
import { compare, derive } from './credential-crypto.ts'
import { requireState } from './store.ts'
import type { Pin, RootCheck } from './store.ts'
import type { CredentialId, GrantId } from '../types.ts'

export type Source = { version: number, path: string }
export type KeyConfig = {
  namespace: string, installation: string, active: number, sources: readonly Source[]
}

async function load(path: string) {
  const dir = dirname(path)
  const parent = await lstat(dir)
  const uid = process.getuid?.()
  requireState(path === resolve(path) && await realpath(dir) === dir &&
    parent.isDirectory() && parent.uid === uid && !(parent.mode & 0o077),'KEY')
  const before = await lstat(path)
  requireState(before.isFile(),'KEY')
  const file = await open(path,constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  const bytes = Buffer.alloc(32)
  try {
    const stat = await file.stat()
    requireState(before.dev === stat.dev && before.ino === stat.ino && stat.isFile() &&
      stat.nlink === 1 && stat.uid === uid && stat.size === 32 && !(stat.mode & 0o077),'KEY')
    requireState((await file.read(bytes,0,32,0)).bytesRead === 32,'KEY')
    const after = await file.stat()
    requireState(after.ctimeMs === stat.ctimeMs && after.size === 32,'KEY')
    return bytes
  } catch (error) {
    bytes.fill(0)
    throw error
  } finally {
    await file.close()
  }
}

export class KeyProvider {
  #keys = new Map<number,Buffer>()
  #namespace: string
  #installation: string
  #active: number

  private constructor(config: KeyConfig) {
    this.#namespace = config.namespace
    this.#installation = config.installation
    this.#active = config.active
  }

  static async open(config: KeyConfig) {
    const provider = new KeyProvider(config)
    try {
      for (const source of config.sources) {
        requireState(positive(source.version) && !provider.#keys.has(source.version),'KEY')
        const key = await load(source.path)
        provider.#keys.set(source.version,key)
        for (const other of provider.#keys.values()) {
          requireState(other === key || !timingSafeEqual(other,key),'KEY')
        }
      }
      requireState(provider.#keys.has(config.active),'KEY')
      return provider
    } catch (error) {
      provider.close()
      throw error
    }
  }

  #check(version: number, key: Buffer): RootCheck {
    const scope = this.#namespace + '/' + this.#installation
    const mac = (label: string) => createHmac('sha256',key).update(label,'ascii').digest('hex')
    return { version, check: mac('TAC/v1/root-check/' + scope + '/' + version),
      fingerprint: mac('TAC/v1/root-reuse/' + scope) }
  }

  checks() {
    return Array.from(this.#keys, ([version,key]) => this.#check(version,key))
  }

  async candidate({ version, path }: Source) {
    requireState(positive(version) && version > this.#active,'KEY')
    const key = await load(path)
    try { return this.#check(version,key) } finally { key.fill(0) }
  }

  prepare(gid: GrantId, cid: CredentialId) {
    const key = this.#keys.get(this.#active)
    requireState(key,'KEY')
    return derive(key,this.#namespace,this.#active,gid,cid)
  }

  verify(pin: Pin, data: Buffer, message?: Buffer) {
    const root = this.#keys.get(pin.version)
    requireState(root,'KEY')
    const key = derive(root,this.#namespace,pin.version,pin.grantId,pin.credentialId)
    try { return compare(key,data,message) } finally { key.fill(0) }
  }

  close() {
    for (const key of this.#keys.values()) key.fill(0)
    this.#keys.clear()
  }
}
