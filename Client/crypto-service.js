// ============================================================
// crypto-service.js
// ============================================================

import { CRYPTO_CONST, Utils, Protocol } from './crypto-core.js';
import { CryptoHash } from './crypto-hash.js';
import { CryptoKX } from './crypto-kx.js';
import { CryptoCipher } from './crypto-cipher.js';

export { CRYPTO_CONST, Utils, Protocol };

export const CryptoService = {
    // Hash / KDF
    sha512Bytes: CryptoHash.sha512Bytes,
    hkdf: CryptoHash.hkdf,
    computeRoomKeyHash: CryptoHash.computeRoomKeyHash.bind(CryptoHash),
    makeSAS: CryptoHash.makeSAS.bind(CryptoHash),

    // Key Exchange (PQC対象領域)
    detectCapabilities: CryptoKX.detectCapabilities,
    genECDH: CryptoKX.genECDH,
    exportPubRaw: CryptoKX.exportPubRaw,
    importPeerPubRaw: CryptoKX.importPeerPubRaw,
    deriveSessionKey: CryptoKX.deriveSessionKey,

    // Cipher (AES)
    importAesKey: CryptoCipher.importAesKey,
    encryptAes: CryptoCipher.encryptAes,
    decryptAes: CryptoCipher.decryptAes
};