// ============================================================
// file-transfer-service.js
// ファイル送受信と暗号化・復号化のオーケストレーションを担当
// ============================================================

import { CryptoKX } from './crypto-kx.js';
import { CryptoCipher } from './crypto-cipher.js';
import { Utils } from './crypto-service.js';
import { KeyStore } from './key-store.js';
import { Config } from './libs/config.js'; // ★追加

const ENTRY_TYPE_HYBRID_PQC = Config.ENTRY_TYPE_HYBRID_PQC; // ★変更
const FILE_V2_MAGIC = Config.FILE_V2_MAGIC; // ★変更
const HYBRID_ALGO = Config.HYBRID_ALGO; // ★変更
const API_BASE_URL = Config.API_BASE_URL; // ★変更

export const FileTransferService = {

    /**
     * 1件のファイル（またはメッセージのみ）の暗号化とアップロード処理
     */
    async processSingleUpload(file, currentMessage, publicKeysB64, recipientToken, token, currentIndex, itemsCount) {
        console.log(`暗号化プロセスを開始します... (${currentIndex + 1}/${itemsCount})`);

        const fileKeyRaw = crypto.getRandomValues(new Uint8Array(32));
        const payloadIv = crypto.getRandomValues(new Uint8Array(12));
        const fileNonce = crypto.getRandomValues(new Uint8Array(16));

        let allEntriesBuffer = new Uint8Array(0);
        let metaCapsules = []; // ★変更: すべてのデバイス用のメタデータを保持する配列
        const safeName = file ? file.name : "message_only"; // ループ外に出す

        for (let j = 0; j < publicKeysB64.length; j++) {
            const bPubB64 = publicKeysB64[j];
            const bPubRaw = Utils.b64urlDecode(bPubB64);
            const bPubKeyObj = await CryptoKX.importPeerPubRaw(bPubRaw, HYBRID_ALGO);

            const ephemeralKeyPair = await CryptoKX.genECDH(HYBRID_ALGO, false);

            const kekRaw = await CryptoKX.deriveSessionKey(ephemeralKeyPair.privateKey, bPubKeyObj, fileNonce, HYBRID_ALGO);
            const kekObj = await CryptoCipher.importAesKey(kekRaw);

            const wrapIv = crypto.getRandomValues(new Uint8Array(12));
            const wrappedFileKeyBuffer = await CryptoCipher.encryptAes(kekObj, wrapIv, new Uint8Array(0), fileKeyRaw);
            const wrappedFileKey = new Uint8Array(wrappedFileKeyBuffer);

            const ephemeralPubRaw = await CryptoKX.exportPubRaw(ephemeralKeyPair.privateKey);

            // この鍵用のヘッダーカプセルを作成
            const entryHeader = new Uint8Array(1 + 2 + ephemeralPubRaw.length + 12 + wrappedFileKey.length);
            let ehOff = 0;
            entryHeader[ehOff++] = ENTRY_TYPE_HYBRID_PQC;
            new DataView(entryHeader.buffer).setUint16(ehOff, ephemeralPubRaw.length, true); ehOff += 2;
            entryHeader.set(ephemeralPubRaw, ehOff); ehOff += ephemeralPubRaw.length;
            entryHeader.set(wrapIv, ehOff); ehOff += 12;
            entryHeader.set(wrappedFileKey, ehOff); ehOff += wrappedFileKey.length;

            // バッファに連結
            allEntriesBuffer = Utils.u8cat(allEntriesBuffer, entryHeader);

            // ★変更: j===0の判定を外し、すべての鍵に対してファイル名を暗号化して配列に追加
            const metaIv = crypto.getRandomValues(new Uint8Array(12));
            const encNameBuffer = await CryptoCipher.encryptAes(kekObj, metaIv, new Uint8Array(0), Utils.encodeText(safeName));
            metaCapsules.push({
                encNameB64: Utils.b64urlEncode(new Uint8Array(encNameBuffer)),
                metaIvB64: Utils.b64urlEncode(metaIv),
                ephemeralPubB64: Utils.b64urlEncode(ephemeralPubRaw)
            });
        }

        // 本体の暗号化
        const fileBuffer = file ? await file.arrayBuffer() : new ArrayBuffer(0);
        const fileNameBuffer = Utils.encodeText(file ? file.name : "");
        const messageBuffer = Utils.encodeText(currentMessage);

        const metaHeader = new Uint8Array(4 + fileNameBuffer.length + 4 + messageBuffer.length);
        const dv = new DataView(metaHeader.buffer);
        let offset = 0;
        dv.setUint32(offset, fileNameBuffer.length, true); offset += 4;
        metaHeader.set(fileNameBuffer, offset); offset += fileNameBuffer.length;
        dv.setUint32(offset, messageBuffer.length, true); offset += 4;
        metaHeader.set(messageBuffer, offset); offset += messageBuffer.length;

        const payload = Utils.u8cat(metaHeader, new Uint8Array(fileBuffer));
        const fileKeyObj = await CryptoCipher.importAesKey(fileKeyRaw);
        const encryptedPayloadBuffer = await CryptoCipher.encryptAes(fileKeyObj, payloadIv, fileNonce, payload);
        const encryptedPayload = new Uint8Array(encryptedPayloadBuffer);

        // ★変更: 鍵の数（publicKeysB64.length）と連結したカプセル（allEntriesBuffer）を結合
        const finalFileBytes = Utils.u8cat(
            new Uint8Array([publicKeysB64.length]), // entryCount
            allEntriesBuffer,
            FILE_V2_MAGIC,
            fileNonce,
            payloadIv,
            encryptedPayload
        );

        const urlRes = await fetch(`${API_BASE_URL}/upload-url`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": `Bearer ${token}`
            },
            body: JSON.stringify({
                isMessageOnly: !file,
                fileSize: finalFileBytes.length,
                recipientToken: recipientToken,
                metaCapsules: metaCapsules,      // ★追加: 配列をそのまま送信
                fileNonce: Utils.b64urlEncode(fileNonce) // ★共通のNonceだけ送る
            })
        });

        if (urlRes.status === 401) {
            throw new Error("有効期限が切れているため送信できません。ページをリロードしてください。");
        }

        // ★修正: サーバーから返されたエラーメッセージ(429のスロットリング等)を取り出して表示するように変更
        if (!urlRes.ok) {
            let errorMsg = "アップロードURLの取得に失敗しました。";
            try {
                const errData = await urlRes.json();
                if (errData.error) errorMsg = errData.error;
            } catch (e) { }
            throw new Error(errorMsg);
        }
        const { uploadUrl, shareId } = await urlRes.json();

        console.log(`S3へ暗号化ファイルを直接アップロードします... (${currentIndex + 1}/${itemsCount})`);

        const putRes = await fetch(uploadUrl, {
            method: "PUT",
            body: finalFileBytes,
            headers: {
                "Content-Type": "application/octet-stream"
            }
        });

        if (!putRes.ok) throw new Error("S3へのアップロードに失敗しました。");

        const completeRes = await fetch(`${API_BASE_URL}/upload-complete`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": `Bearer ${token}`
            },
            body: JSON.stringify({ shareId })
        });

        if (!completeRes.ok) throw new Error("アップロード完了処理に失敗しました。");
    },

    /**
     * ファイルのダウンロードと復号処理
     */
    async decryptAndDownload(token, shareId, objectKey) {
        console.log(`ファイル(${objectKey})のダウンロードと復号を開始します...`);

        const headers = { "Authorization": `Bearer ${token}` };
        const urlRes = await fetch(`${API_BASE_URL}/download-url?shareId=${encodeURIComponent(shareId)}`, {
            headers: headers,
            cache: 'no-store'
        });

        if (!urlRes.ok) {
            let errorMsg = "ダウンロードURLの取得に失敗しました。";
            try {
                const errData = await urlRes.json();
                if (errData.error) errorMsg = errData.error;
            } catch (e) { }

            // ステータスコードを持たせたカスタムエラーを生成
            const err = new Error(errorMsg);
            err.status = urlRes.status;
            throw err;
        }
        const { downloadUrl } = await urlRes.json();

        const s3Res = await fetch(downloadUrl);
        if (!s3Res.ok) {
            // ★追加: S3側で実ファイルが消えていた場合のケア
            const err = new Error("実ファイルがサーバー上に存在しません（送信者による削除、または期限切れ）。");
            err.status = 404;
            throw err;
        }
        const encryptedFileBuffer = await s3Res.arrayBuffer();
        const encryptedFileU8 = new Uint8Array(encryptedFileBuffer);

        let off = 0;
        const entryCount = encryptedFileU8[off++];

        // ★変更: 含まれているすべての鍵カプセルを一旦配列に読み込む
        const entries = [];
        for (let i = 0; i < entryCount; i++) {
            const entryType = encryptedFileU8[off++];
            if (entryType !== ENTRY_TYPE_HYBRID_PQC) throw new Error("サポートされていない暗号化形式です。");

            const dv = new DataView(encryptedFileU8.buffer);
            const pubLen = dv.getUint16(off, true); off += 2;

            const ephemeralPubRaw = encryptedFileU8.slice(off, off + pubLen); off += pubLen;
            const wrapIv = encryptedFileU8.slice(off, off + 12); off += 12;
            const wrappedFileKey = encryptedFileU8.slice(off, off + 48); off += 48;

            entries.push({ ephemeralPubRaw, wrapIv, wrappedFileKey });
        }

        const magic = encryptedFileU8.slice(off, off + 4); off += 4;
        if (magic[0] !== 0x50 || magic[1] !== 0x43 || magic[2] !== 0x32 || magic[3] !== 0x00) {
            throw new Error("不正なファイルフォーマットです (MAGIC不一致)。");
        }

        const fileNonce = encryptedFileU8.slice(off, off + 16); off += 16;
        const payloadIv = encryptedFileU8.slice(off, off + 12); off += 12;
        const encryptedPayload = encryptedFileU8.slice(off);

        const isHostUser = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
        let myEmail = null;
        if (isHostUser) {
            myEmail = await KeyStore.getKeyPair('publichat_host_email');
        } else {
            myEmail = await KeyStore.getKeyPair('publichat_guest_email');
        }

        if (!myEmail) throw new Error("ユーザーのメールアドレス情報が見つかりません。");

        const serializedKey = await KeyStore.getKeyPair(myEmail);
        if (!serializedKey) throw new Error("秘密鍵が見つかりません。");

        let myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
        let fileKeyObj = null;
        for (const entry of entries) {
            try {
                const ephemeralPubObj = await CryptoKX.importPeerPubRaw(entry.ephemeralPubRaw, HYBRID_ALGO);
                const kekRaw = await CryptoKX.deriveSessionKey(myKeyPair.privateKey, ephemeralPubObj, fileNonce, HYBRID_ALGO);
                const kekObj = await CryptoCipher.importAesKey(kekRaw);

                const fileKeyBuffer = await CryptoCipher.decryptAes(kekObj, entry.wrapIv, new Uint8Array(0), entry.wrappedFileKey);
                fileKeyObj = await CryptoCipher.importAesKey(new Uint8Array(fileKeyBuffer));
                break; // 復号成功したらループを抜ける
            } catch (e) {
                // 自分の鍵ではないカプセルの場合はエラーになるので無視して次へ
            }
        }

        if (!fileKeyObj) {
            throw new Error("このデバイスの鍵では復号できません。（古いデバイス宛の可能性があります）");
        }

        const payloadBuffer = await CryptoCipher.decryptAes(fileKeyObj, payloadIv, fileNonce, encryptedPayload);

        const payloadU8 = new Uint8Array(payloadBuffer);
        const payloadDv = new DataView(payloadBuffer);

        let pOff = 0;
        const fileNameLen = payloadDv.getUint32(pOff, true); pOff += 4;
        const fileNameBuffer = payloadU8.slice(pOff, pOff + fileNameLen); pOff += fileNameLen;
        const fileName = new TextDecoder().decode(fileNameBuffer);

        const messageLen = payloadDv.getUint32(pOff, true); pOff += 4;
        const messageBuffer = payloadU8.slice(pOff, pOff + messageLen); pOff += messageLen;
        const message = new TextDecoder().decode(messageBuffer);

        const fileData = payloadU8.slice(pOff);
        return { message, fileName, fileData };
    }
};