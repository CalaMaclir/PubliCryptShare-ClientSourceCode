// ============================================================
// crypto-core.js
// ============================================================

import { Config } from './libs/config.js'; // ★追加

export const CRYPTO_CONST = Object.freeze({
    ALGO_AES: Config.ALGO_AES,
    ALGO_HASH_512: Config.ALGO_HASH_512,
    ALGO_HMAC: "HMAC",
    ALGO_PBKDF2: "PBKDF2",
    PBKDF_ITER: Config.PBKDF_ITER,
    PBKDF_BITS: Config.PBKDF_BITS,
    SALT_STRING: Config.SALT_STRING,
    INFO_CHAT: Config.INFO_CHAT,
    INFO_FILE: Config.INFO_FILE,
    INFO_AUTH: Config.INFO_AUTH,
    SIGN_PREFIX: "keyInit|",
    SIGN_SEP: "|",
    VER: 1,
    MSG_TEXT: 1,
    MSG_FILE_CHUNK: 2,
});

const te = new TextEncoder();
const td = new TextDecoder();

export const Utils = {
    u8cat(...parts) {
        const total = parts.reduce((a, p) => a + p.length, 0);
        const out = new Uint8Array(total);
        let off = 0;
        for (const p of parts) { out.set(p, off); off += p.length; }
        return out;
    },

    b64urlEncode(u8) {
        let s = "";
        for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
        return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    },

    b64urlDecode(s) {
        const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
        const bin = atob(b64);
        const u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        return u8;
    },

    u32le(n) {
        const b = new Uint8Array(4);
        new DataView(b.buffer).setUint32(0, n >>> 0, true);
        return b;
    },

    readU32LE(dv, off) {
        return dv.getUint32(off, true) >>> 0;
    },

    createFileId() {
        const raw = crypto.getRandomValues(new Uint8Array(16));
        return { raw, b64: this.b64urlEncode(raw) };
    },

    encodeText(text) { return te.encode(text); },
    decodeText(u8) { return td.decode(u8); }
};

export const Protocol = {
    aadText(seq) {
        return Utils.u8cat(new Uint8Array([CRYPTO_CONST.VER & 0xff, CRYPTO_CONST.MSG_TEXT & 0xff]), Utils.u32le(seq));
    },

    aadFileChunk(fileIdRaw16, index, totalChunks) {
        return Utils.u8cat(
            new Uint8Array([CRYPTO_CONST.VER & 0xff, CRYPTO_CONST.MSG_FILE_CHUNK & 0xff]),
            fileIdRaw16,
            Utils.u32le(index),
            Utils.u32le(totalChunks)
        );
    },

    packTextFrame(seq, iv12, ctU8) {
        const headerLen = 1 + 1 + 4 + 12 + 4;
        const out = new Uint8Array(headerLen + ctU8.length);
        let off = 0;
        out[off++] = CRYPTO_CONST.VER;
        out[off++] = CRYPTO_CONST.MSG_TEXT;
        out.set(Utils.u32le(seq), off); off += 4;
        out.set(iv12, off); off += 12;
        out.set(Utils.u32le(ctU8.length), off); off += 4;
        out.set(ctU8, off);
        return out.buffer;
    },

    packFileChunkFrame(fileIdRaw16, index, totalChunks, iv12, ctU8) {
        const headerLen = 1 + 1 + 16 + 4 + 4 + 12 + 4;
        const out = new Uint8Array(headerLen + ctU8.length);
        let off = 0;
        out[off++] = CRYPTO_CONST.VER;
        out[off++] = CRYPTO_CONST.MSG_FILE_CHUNK;
        out.set(fileIdRaw16, off); off += 16;
        out.set(Utils.u32le(index), off); off += 4;
        out.set(Utils.u32le(totalChunks), off); off += 4;
        out.set(iv12, off); off += 12;
        out.set(Utils.u32le(ctU8.length), off); off += 4;
        out.set(ctU8, off);
        return out.buffer;
    },

    unpack(buf) {
        const u8 = new Uint8Array(buf);
        const dv = new DataView(buf);
        let off = 0;
        if (u8.length < 2) throw new Error("Frame too short");

        const ver = u8[off++];
        const type = u8[off++];

        if (ver !== CRYPTO_CONST.VER) throw new Error(`Unknown Ver: ${ver}`);

        if (type === CRYPTO_CONST.MSG_TEXT) {
            const seq = Utils.readU32LE(dv, off); off += 4;
            const iv12 = u8.slice(off, off + 12); off += 12;
            const ctLen = Utils.readU32LE(dv, off); off += 4;
            if (off + ctLen > u8.length) throw new Error("Invalid ctLen");
            const ct = u8.slice(off, off + ctLen);
            return { type, seq, iv12, ct };
        }
        else if (type === CRYPTO_CONST.MSG_FILE_CHUNK) {
            const fileIdRaw16 = u8.slice(off, off + 16); off += 16;
            const index = Utils.readU32LE(dv, off); off += 4;
            const totalChunks = Utils.readU32LE(dv, off); off += 4;
            const iv12 = u8.slice(off, off + 12); off += 12;
            const ctLen = Utils.readU32LE(dv, off); off += 4;
            if (off + ctLen > u8.length) throw new Error("Invalid ctLen");
            const ct = u8.slice(off, off + ctLen);
            return { type, fileIdRaw16, index, totalChunks, iv12, ct };
        }

        throw new Error(`Unknown MsgType: ${type}`);
    }
};