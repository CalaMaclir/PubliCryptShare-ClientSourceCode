// ============================================================
// crypto-hash.js
// HKDFのPolyfillを追加し、古いブラウザ(P-521のみ対応環境)でも動作可能にする
// ============================================================

import { CRYPTO_CONST, Utils } from './crypto-core.js';
import { Config } from './libs/config.js'; // ★追加（必要に応じて直接Configを参照）

export const CryptoHash = {
    async sha512Bytes(data) {
        const buf = data instanceof ArrayBuffer ? data : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        const hash = await crypto.subtle.digest(CRYPTO_CONST.ALGO_HASH_512, buf);
        return new Uint8Array(hash);
    },

    // HKDF (Native or Polyfill)
    async hkdf(ikmU8, saltU8, infoStr, length) {
        try {
            // 1. まずネイティブ実装を試みる
            const key = await crypto.subtle.importKey("raw", ikmU8, "HKDF", false, ["deriveBits"]);
            const bits = await crypto.subtle.deriveBits(
                { name: "HKDF", hash: CRYPTO_CONST.ALGO_HASH_512, salt: saltU8, info: Utils.encodeText(infoStr) },
                key,
                length * 8
            );
            return new Uint8Array(bits);
        } catch (e) {
            // 2. 失敗した場合（HKDF未対応ブラウザ）、HMAC-SHA512で手動計算する (RFC 5869)
            // console.warn("Native HKDF not supported, using polyfill.", e);
            return this.hkdfPolyfill(ikmU8, saltU8, infoStr, length);
        }
    },

    // HKDF-SHA-512 Polyfill
    async hkdfPolyfill(ikmU8, saltU8, infoStr, length) {
        // Step 1: Extract (PRK = HMAC-Hash(salt, IKM))
        // saltが空の場合はHashLen(64bytes)の0埋めとするが、WebCryptoのHMAC importは任意の長さを許容するはず
        // ただし念のため空ならデフォルトソルトを使うなどの配慮も可能だが、ここではそのまま渡す

        const saltKey = await crypto.subtle.importKey(
            "raw",
            saltU8.length > 0 ? saltU8 : new Uint8Array(64), // 空ならゼロパディング
            { name: "HMAC", hash: "SHA-512" },
            false,
            ["sign"]
        );
        const prkBuf = await crypto.subtle.sign("HMAC", saltKey, ikmU8);
        const prkU8 = new Uint8Array(prkBuf);

        // Step 2: Expand (OKM = HMAC-Hash(PRK, T(1) | info | 0x01) ...)
        // 今回は length=32 (256bits) しか要求しないため、SHA-512 (64bytes) の1ブロック分で足りる
        const infoU8 = Utils.encodeText(infoStr);
        const counter = new Uint8Array([1]); // T(1)

        // input = info || 0x01
        const input = Utils.u8cat(infoU8, counter);

        const prkKey = await crypto.subtle.importKey(
            "raw",
            prkU8,
            { name: "HMAC", hash: "SHA-512" },
            false,
            ["sign"]
        );
        const t1Buf = await crypto.subtle.sign("HMAC", prkKey, input);

        // 必要な長さだけ切り出す
        return new Uint8Array(t1Buf).slice(0, length);
    },

    async computeRoomKeyHash(password) {
        const normalized = (password || "").trim().normalize("NFC");
        const enc = new TextEncoder();

        // CRYPTO_CONST経由でConfigの値を参照
        const salt = enc.encode(CRYPTO_CONST.SALT_STRING);
        const keyMaterial = await crypto.subtle.importKey(
            "raw", enc.encode(normalized), { name: CRYPTO_CONST.ALGO_PBKDF2 }, false, ["deriveBits"]
        );
        const derivedKeyBits = await crypto.subtle.deriveBits(
            {
                name: CRYPTO_CONST.ALGO_PBKDF2,
                salt: salt,
                iterations: CRYPTO_CONST.PBKDF_ITER,
                hash: CRYPTO_CONST.ALGO_HASH_512
            },
            keyMaterial, CRYPTO_CONST.PBKDF_BITS
        );


        const pwHash = new Uint8Array(derivedKeyBits);
        const roomKeyHash = await crypto.subtle.digest(CRYPTO_CONST.ALGO_HASH_512, pwHash);

        return {
            pwHash,
            roomKeyHashB64: Utils.b64urlEncode(new Uint8Array(roomKeyHash))
        };
    },

    async makeSAS(pubA_U8, pubB_U8, saltU8) {
        const a = Utils.b64urlEncode(pubA_U8);
        const b = Utils.b64urlEncode(pubB_U8);
        const [x, y] = a < b ? [pubA_U8, pubB_U8] : [pubB_U8, pubA_U8];
        const h = await this.sha512Bytes(Utils.u8cat(x, y, saltU8));
        const dv = new DataView(h.buffer);
        const n1 = dv.getUint32(0, true) % 1000000;
        const n2 = dv.getUint32(4, true) % 1000000;
        return `${String(n1).padStart(6, "0")}-${String(n2).padStart(6, "0")}`;
    }
};