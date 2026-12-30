import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto'
import { types } from 'node:util'
import type { CredentialId, GrantId } from '../types.ts'

export function derive(root: Buffer, namespace: string, version: number, gid: GrantId, cid: CredentialId) {
  const info = Buffer.from('TAC/v1/credential/' + namespace + '/' + version + '/' + gid, 'ascii')
  return Buffer.from(hkdfSync('sha256',root,Buffer.from(cid,'hex'),info,32))
}

export function decodeSecret(text: string): Buffer | null {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(text)) return null
  const bytes = Buffer.from(text,'base64url')
  if (bytes.length === 32 && bytes.toString('base64url') === text) return bytes
  bytes.fill(0)
  return null
}

export function copyInput(input: Uint8Array, tag: boolean) {
  if (!types.isUint8Array(input) || types.isSharedArrayBuffer(input.buffer) ||
      (tag ? input.byteLength !== 32 : input.byteLength > 8192)) return null
  return Buffer.from(input)
}

export function compare(key: Buffer, presented: Buffer, message?: Buffer): boolean {
  if (presented.length !== 32) return false
  if (!message) return timingSafeEqual(key,presented)
  const expected = createHmac('sha256',key).update(message).digest()
  try {
    return timingSafeEqual(expected,presented)
  } finally {
    expected.fill(0)
  }
}
