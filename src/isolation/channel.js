// Authenticated, encrypted channel between the app and a shard's main thread.
//
// Why: cells (worker threads) share their shard's file-descriptor table, and Node's permission model does not check
// operations on descriptors that are already open. A cell can read and write the shard's IPC descriptor directly,
// bypassing the shard main thread (found by an internal audit, 2026-12-18). So every frame on that channel must be
// unreadable and unforgeable for cells:
// - X25519 key agreement runs before the shard creates any cell, so no cell can observe or tamper with it
// - AES-256-GCM per frame, one key per direction, implicit per-direction counters as nonces: a dropped, replayed,
//   reordered, or injected frame fails authentication
// - any failure is fatal for the channel: the app kills the shard (a cell can still crash its own shard: DoS only)
import { generateKeyPairSync, diffieHellman, createPublicKey, hkdfSync, createCipheriv, createDecipheriv } from 'node:crypto';
import { MAX_FRAME } from './frames.js';

// a frame carries the message encrypted and in base64: longer by a third
const MAX_TEXT = Math.floor((MAX_FRAME - 1024) * 0.74);

export class ChannelError extends Error {}

export class SecureChannel {
  #role;
  #privateKey;
  #tx;
  #rx;
  #txCount = 0n;
  #rxCount = 0n;
  publicKey;

  /** @param {'app' | 'shard'} role */
  constructor(role) {
    this.#role = role;
    const { publicKey, privateKey } = generateKeyPairSync('x25519');
    this.#privateKey = privateKey;
    this.publicKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  }

  get established() {
    return this.#tx !== undefined;
  }

  /** Complete the handshake with the peer's public key (base64 SPKI). */
  establish(peerPublicKey) {
    if (this.established) throw new ChannelError('already established');
    if (typeof peerPublicKey !== 'string' || peerPublicKey.length > 200) throw new ChannelError('bad public key');
    let peer;
    try {
      peer = createPublicKey({ key: Buffer.from(peerPublicKey, 'base64'), format: 'der', type: 'spki' });
    } catch {
      throw new ChannelError('bad public key');
    }
    if (peer.asymmetricKeyType !== 'x25519') throw new ChannelError('bad public key');
    const shared = diffieHellman({ privateKey: this.#privateKey, publicKey: peer });
    const [appKey, shardKey] = this.#role === 'app' ? [this.publicKey, peerPublicKey] : [peerPublicKey, this.publicKey];
    const okm = Buffer.from(hkdfSync('sha256', shared, Buffer.from(`${appKey}|${shardKey}`), 'lootless:shard-channel:v1', 64));
    const appToShard = okm.subarray(0, 32);
    const shardToApp = okm.subarray(32, 64);
    [this.#tx, this.#rx] = this.#role === 'app' ? [appToShard, shardToApp] : [shardToApp, appToShard];
    this.#privateKey = undefined;
  }

  static #nonce(count) {
    const n = Buffer.alloc(12);
    n.writeBigUInt64BE(count, 4);
    return n;
  }

  /** Encrypt a message into a frame for process.send / child.send. */
  seal(message) {
    if (!this.established) throw new ChannelError('not established');
    // before the counter moves: a message that does not become JSON (a BigInt), or that the pipe would refuse as too
    // long, would leave the two ends out of step
    const text = JSON.stringify(message);
    if (Buffer.byteLength(text) > MAX_TEXT) throw new ChannelError('message too large');
    const cipher = createCipheriv('aes-256-gcm', this.#tx, SecureChannel.#nonce(this.#txCount++));
    const ct = Buffer.concat([cipher.update(text, 'utf8'), cipher.final(), cipher.getAuthTag()]);
    return { t: 'x', c: ct.toString('base64') };
  }

  /** Decrypt and authenticate a frame. Throws ChannelError on anything unexpected; the caller must treat it as fatal. */
  open(frame) {
    if (!this.established) throw new ChannelError('not established');
    if (!frame || frame.t !== 'x' || typeof frame.c !== 'string') throw new ChannelError('unexpected frame');
    const buf = Buffer.from(frame.c, 'base64');
    if (buf.length < 16) throw new ChannelError('short frame');
    const decipher = createDecipheriv('aes-256-gcm', this.#rx, SecureChannel.#nonce(this.#rxCount));
    decipher.setAuthTag(buf.subarray(buf.length - 16));
    let text;
    try {
      text = Buffer.concat([decipher.update(buf.subarray(0, buf.length - 16)), decipher.final()]).toString('utf8');
    } catch {
      throw new ChannelError('authentication failed');
    }
    this.#rxCount++;
    return JSON.parse(text);
  }
}
