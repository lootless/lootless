// Built-in methods and Node functions as they were when Lootless loaded (src/primordials-core.js), and the crypto
// functions the checks call.
import { hash as cryptoHash, randomBytes as cryptoRandomBytes } from 'node:crypto';

export * from './primordials-core.js';
export const CryptoHash = cryptoHash;
export const CryptoRandomBytes = cryptoRandomBytes;
