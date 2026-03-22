// ============================================================
// crypto-kx.js
// ============================================================

import { CRYPTO_CONST, Utils } from './crypto-core.js';
import { CryptoHash } from './crypto-hash.js';
import { Config } from './libs/config.js'; // ★追加

let mlkem = null;
const HYBRID_ALGO = Config.HYBRID_ALGO; // ★変更

export const CryptoKX = {
    async detectCapabilities() {
        const algos = [];
        const tests = [
            { label: "X25519", gen: { name: "X25519" }, importAlgo: { name: "X25519" }, bits: 256 },
            { label: "P-521", gen: { name: "ECDH", namedCurve: "P-521" }, importAlgo: { name: "ECDH", namedCurve: "P-521" }, bits: 528 },
            { label: "P-256", gen: { name: "ECDH", namedCurve: "P-256" }, importAlgo: { name: "ECDH", namedCurve: "P-256" }, bits: 256 }
        ];

        for (const t of tests) {
            try {
                const kp = await crypto.subtle.generateKey(t.gen, true, ["deriveBits"]);
                const rawPub = await crypto.subtle.exportKey("raw", kp.publicKey);
                const pub = await crypto.subtle.importKey("raw", rawPub, t.importAlgo, true, []);
                await crypto.subtle.deriveBits({ name: t.gen.name, public: pub }, kp.privateKey, t.bits);
                algos.push(t.label);
            } catch (e) { }
        }

        // ★修正: X25519が使える場合のみ、必要に応じてML-KEMをロードする
        if (algos.includes("X25519")) {
            try {
                // ここで初めて読み込む (Dynamic Import)
                // ネットワーク負荷とメモリを節約
                const m = await import('./libs/mlkem.js');
                mlkem = m.default || m; // export default かどうかで分岐吸収

                if (mlkem && mlkem.generateKey) {
                    algos.push(HYBRID_ALGO);
                }
            } catch (e) {
                console.warn("ML-KEM skipped (not found or memory saving):", e);
            }
        }

        return algos;
    },

    // 鍵生成 (Hybrid対応)
    async genECDH(algoName, isOfferer) {
        if (algoName === HYBRID_ALGO) {
            // ここに来る時点で mlkem はロード済みのはずだが、念のためチェック
            if (!mlkem) throw new Error("ML-KEM module not loaded");

            // 1. X25519 (標準WebCrypto)
            const x25519Kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
            let mlkemKp = null;

            // 2. ML-KEM-768 (WASM wrapper)
            // Offerer (受信側) のみが鍵ペアを作成します
            if (isOfferer) {
                // mlkem.js API: generateKey(algo, extractable, usages) -> { publicKey, privateKey } (CryptoKey objects)
                // KEMの標準として、受信側(Offerer)は decapsulate、送信側(Answerer)は encapsulate を行います。
                mlkemKp = await mlkem.generateKey(
                    { name: "ML-KEM-768" },
                    true,
                    ["encapsulateBits", "decapsulateBits"]
                );
            }
            // Answerer は後で Encapsulate するので、ここでは鍵を作らない

            return {
                type: "hybrid",
                isOfferer,
                x25519: x25519Kp,
                mlkem: mlkemKp, // { publicKey, privateKey } (CryptoKey objects) or null
                mlkemCT: null   // Answererが後で生成するCiphertext
            };
        }

        // 既存ECDH
        if (algoName === "X25519") {
            return crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
        } else if (algoName === "P-521") {
            return crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-521" }, true, ["deriveBits"]);
        } else {
            return crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
        }
    },

    // 公開鍵エクスポート (相手に送るためのバイト列化)
    async exportPubRaw(keyPairOrKey) {
        // ★追加: ラッパー（_ref）がある場合は解除して本来のオブジェクトを参照する
        const kp = keyPairOrKey._ref || keyPairOrKey;

        // ★修正: keyPair を kp に置き換える
        if (kp.type === "hybrid") {
            const x25519Raw = await crypto.subtle.exportKey("raw", kp.x25519.publicKey); // 32 bytes

            // Offerer: X25519 + MLKEM_Pub
            if (kp.isOfferer) {
                const mlkemPubBuf = await mlkem.exportKey("raw-public", kp.mlkem.publicKey);
                return Utils.u8cat(new Uint8Array(x25519Raw), new Uint8Array(mlkemPubBuf));
            }
            // Answerer: X25519 + MLKEM_CT (あれば)
            else {
                if (kp.mlkemCT) {
                    return Utils.u8cat(new Uint8Array(x25519Raw), kp.mlkemCT); // CTは既にUint8Array
                } else {
                    return new Uint8Array(x25519Raw); // まだCTがない場合
                }
            }
        }

        // 既存ECDH
        // ★修正: keyPair を kp に置き換え、publicKey がない場合は直接扱う
        const raw = await crypto.subtle.exportKey("raw", kp.publicKey || kp);
        return new Uint8Array(raw);
    },

    // 相手の公開鍵インポート
    async importPeerPubRaw(rawU8, algoName) {
        if (algoName === HYBRID_ALGO) {
            // 先頭32バイトは常にX25519
            if (rawU8.length < 32) throw new Error("Key too short");
            const x25519Raw = rawU8.slice(0, 32);
            const rest = rawU8.slice(32); // 残りは ML-KEM PubKey(1184) または CT(1088)

            const x25519Pub = await crypto.subtle.importKey("raw", x25519Raw, { name: "X25519" }, true, []);

            return {
                type: "hybrid",
                x25519: x25519Pub,
                rest: rest // ここではバイト列のまま保持し、deriveSessionKeyで解釈する
            };
        }

        // 既存ECDH
        if (algoName === "X25519") {
            return crypto.subtle.importKey("raw", rawU8, { name: "X25519" }, true, []);
        } else if (algoName === "P-521") {
            return crypto.subtle.importKey("raw", rawU8, { name: "ECDH", namedCurve: "P-521" }, true, []);
        } else {
            return crypto.subtle.importKey("raw", rawU8, { name: "ECDH", namedCurve: "P-256" }, true, []);
        }
    },



    // セッション鍵導出
    async deriveSessionKey(myPrivKeyObj, peerPubKeyObj, saltU8, algoName, infoStr = CRYPTO_CONST.INFO_CHAT) {
        if (algoName === HYBRID_ALGO) {
            // 自己参照ハック経由で自分の鍵ペアを取得
            const myObj = myPrivKeyObj._ref || myPrivKeyObj;

            // 1. X25519 共有シークレット導出
            const ss_x25519_bits = await crypto.subtle.deriveBits(
                { name: "X25519", public: peerPubKeyObj.x25519 },
                myObj.x25519.privateKey,
                256
            );
            const ss_x25519 = new Uint8Array(ss_x25519_bits);
            let ss_kem = null;

            // 2. ML-KEM
            if (myObj.isOfferer) {
                // Offerer = Decapsulator (受信側)
                // 相手(Answerer)から送られてきたのは Ciphertext (CT)
                const ct = peerPubKeyObj.rest;
                if (ct.length !== 1088) throw new Error("Invalid ML-KEM Ciphertext length");

                // mlkem.js API: decapsulateBits(algo, privateKey, ciphertext) -> ArrayBuffer
                const ssBuf = await mlkem.decapsulateBits(
                    { name: "ML-KEM-768" },
                    myObj.mlkem.privateKey,
                    ct
                );
                ss_kem = new Uint8Array(ssBuf);
            } else {
                // Answerer = Encapsulator (送信側)
                // 相手(Offerer)から送られてきたのは Public Key
                const peerPubRaw = peerPubKeyObj.rest;
                if (peerPubRaw.length !== 1184) throw new Error("Invalid ML-KEM Public Key length");

                // まず相手の公開鍵を CryptoKey としてインポート
                // importKey(format, keyData, algo, extractable, usages)
                const peerKemPub = await mlkem.importKey(
                    "raw-public",
                    peerPubRaw,
                    { name: "ML-KEM-768" },
                    true,
                    ["encapsulateBits"]
                );

                // mlkem.js API: encapsulateBits(algo, publicKey) -> { ciphertext: ArrayBuffer, sharedKey: ArrayBuffer }
                const res = await mlkem.encapsulateBits(
                    { name: "ML-KEM-768" },
                    peerKemPub
                );

                // 次回の exportPubRaw で相手に送るため CT を保存
                myObj.mlkemCT = new Uint8Array(res.ciphertext);
                ss_kem = new Uint8Array(res.sharedKey);
            }

            // 3. 結合 (X25519 || ML-KEM)
            const combined = Utils.u8cat(ss_x25519, ss_kem);

            // 4. KDFで最終的なAES鍵を生成
            return CryptoHash.hkdf(combined, saltU8, infoStr, 32);
        }

        // 既存ECDH
        let bits;
        if (algoName === "X25519") {
            bits = await crypto.subtle.deriveBits({ name: "X25519", public: peerPubKeyObj }, myPrivKeyObj, 256);
        } else if (algoName === "P-521") {
            bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peerPubKeyObj }, myPrivKeyObj, 528);
        } else {
            bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peerPubKeyObj }, myPrivKeyObj, 256);
        }
        return CryptoHash.hkdf(new Uint8Array(bits), saltU8, infoStr, 32);
    },
    // --- 既存の deriveSessionKey 関数など ---

    // ★追加: IndexedDB保存用に鍵ペアをバイト配列(JSON)に変換する
    async serializeKeyPair(keyPair) {
        if (keyPair.type !== "hybrid") return keyPair;

        const x25519_pub = await crypto.subtle.exportKey("jwk", keyPair.x25519.publicKey);
        const x25519_priv = await crypto.subtle.exportKey("jwk", keyPair.x25519.privateKey);

        let mlkem_pub = null;
        let mlkem_priv = null;

        if (keyPair.isOfferer && keyPair.mlkem) {
            // ML-KEM鍵をエクスポート (公開鍵はraw-public、秘密鍵はpkcs8)
            const pubBuf = await mlkem.exportKey("raw-public", keyPair.mlkem.publicKey);
            const privBuf = await mlkem.exportKey("pkcs8", keyPair.mlkem.privateKey);
            mlkem_pub = Array.from(new Uint8Array(pubBuf));
            mlkem_priv = Array.from(new Uint8Array(privBuf));
        }

        return {
            type: "hybrid_serialized",
            isOfferer: keyPair.isOfferer,
            x25519: { pub: x25519_pub, priv: x25519_priv },
            mlkem: (mlkem_pub && mlkem_priv) ? { pub: mlkem_pub, priv: mlkem_priv } : null
        };
    },

    // ★追加: IndexedDBから取り出したバイト配列(JSON)を鍵オブジェクトに復元する
    async deserializeKeyPair(data) {
        if (!data || data.type !== "hybrid_serialized") return data;

        const x25519_pub = await crypto.subtle.importKey("jwk", data.x25519.pub, { name: "X25519" }, true, []);
        const x25519_priv = await crypto.subtle.importKey("jwk", data.x25519.priv, { name: "X25519" }, true, ["deriveBits"]);

        let mlkemObj = null;
        if (data.mlkem) {
            const pubBuf = new Uint8Array(data.mlkem.pub).buffer;
            const privBuf = new Uint8Array(data.mlkem.priv).buffer;
            // エクスポート時と同じ形式でインポート
            const pub = await mlkem.importKey("raw-public", pubBuf, { name: "ML-KEM-768" }, true, ["encapsulateBits"]);
            const priv = await mlkem.importKey("pkcs8", privBuf, { name: "ML-KEM-768" }, true, ["decapsulateBits"]);
            mlkemObj = { publicKey: pub, privateKey: priv };
        }

        const ret = {
            type: "hybrid",
            isOfferer: data.isOfferer,
            x25519: { publicKey: x25519_pub, privateKey: x25519_priv },
            mlkem: mlkemObj,
            mlkemCT: null
        };
        // ラッパー互換性の復元
        ret.privateKey = { _ref: ret };
        ret.publicKey = { _ref: ret };
        return ret;
    }
};



// ラッパー (webrtc-client.js互換用)
const origGen = CryptoKX.genECDH;
CryptoKX.genECDH = async function (algo, isOfferer) {
    const ret = await origGen(algo, isOfferer);
    if (ret.type === "hybrid") {
        ret.privateKey = { _ref: ret };
        ret.publicKey = { _ref: ret };
    }
    return ret;
};

