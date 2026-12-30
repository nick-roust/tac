import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { openTac } from '@roust/tac'
import { decode32, ok, sandbox, sign, unlimited } from './support.js'

// Use only when the host protocol specifies lowercase hex tags.
function fromHex(text: string) {
  if (!/^[0-9a-f]{64}$/.test(text)) throw new Error('Invalid tag')
  return Buffer.from(text, 'hex')
}

test('known answer, canonical decoding and verification with a real issued key', () => sandbox(async options => {
  const message = Buffer.from('sample-v1\norder-42\n€', 'utf8')
  const synthetic = '4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3-Pn6-_z9_v8'
  const expected = '9C0GlZxv4TM0rTNoFVdpd9vydt3Hj_3ETI6xgF4tgZI'
  assert.equal(message.toString('hex'), '73616d706c652d76310a6f726465722d34320ae282ac')
  assert.equal(sign(synthetic, message).toString('base64url'), expected)
  const hex = 'f42d06959c6fe13334ad336815576977dbf276ddc78ffdc44c8eb1805e2d8192'
  assert.deepEqual(fromHex(hex), decode32(expected))
  assert.throws(() => fromHex(hex.toUpperCase()))
  assert.throws(() => fromHex(hex + '00'))
  assert.throws(() => decode32(synthetic + '='))
  assert.throws(() => decode32(synthetic.slice(0, -1) + '9'))
  const t = ok(await openTac(options))
  try {
    const c = ok(await t.admin.issue(unlimited))
    assert.equal(c.secret.length, 43)
    const wire = sign(c.secret, message).toString('base64url')
    const verify = (tag: Buffer) => t.verifier.verifyHmacSha256(c.credentialId, message, tag)
    assert.equal(ok(await verify(decode32(wire))).grantId, c.grantId)
    const hexTag = sign(c.secret, message).toString('hex')
    assert.equal(ok(await verify(fromHex(hexTag))).grantId, c.grantId)
    const textKey = createHmac('sha256', c.secret).update(message).digest()
    for (const bad of [textKey, Buffer.from(wire, 'utf8'), sign(c.secret, Buffer.concat([message, Buffer.of(10)]))]) {
      assert.equal((await verify(bad)).kind, 'denied')
    }
  } finally { ok(await t.lifecycle.close()) }
}))
