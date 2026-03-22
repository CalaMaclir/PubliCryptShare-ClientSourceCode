// ============================================================
// key-store.js (改修版)
// IndexedDBを利用した複数鍵ペア・クーポンの管理
// ============================================================
import { Config } from './libs/config.js';
const DB_NAME = Config.DB_NAME;     // ★変更
const STORE_NAME = Config.STORE_NAME; // ★変更
const DB_VERSION = Config.DB_VERSION; // ★変更

export const KeyStore = {
    async initDB() {
        return new Promise((resolve, reject) => {
            const request = indexedDB.open(DB_NAME, DB_VERSION);

            request.onupgradeneeded = (event) => {
                const db = event.target.result;
                if (!db.objectStoreNames.contains(STORE_NAME)) {
                    db.createObjectStore(STORE_NAME, { keyPath: "id" });
                }
            };
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
    },

   async saveKeyPair(id, keyPairObj) {
        const db = await this.initDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(STORE_NAME, "readwrite");
            
            // ★追加: トランザクション完了・中断・エラー時にDBを閉じる
            tx.oncomplete = () => db.close();
            tx.onabort = () => db.close();
            tx.onerror = () => db.close();

            const store = tx.objectStore(STORE_NAME);
            const request = store.put({ id: id, keyPair: keyPairObj, createdAt: Date.now() });
            request.onsuccess = () => resolve();
            request.onerror = () => reject(request.error);
        });
    },

   async getKeyPair(id) {
        const db = await this.initDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(STORE_NAME, "readonly");
            
            // ★追加: トランザクション完了・中断・エラー時にDBを閉じる
            tx.oncomplete = () => db.close();
            tx.onabort = () => db.close();
            tx.onerror = () => db.close();

            const store = tx.objectStore(STORE_NAME);
            const request = store.get(id);
            request.onsuccess = () => resolve(request.result ? request.result.keyPair : null);
            request.onerror = () => reject(request.error);
        });
    },

    // --- 複数クーポン管理用メソッド ---

    // 全ての保存済みクーポン情報を取得
    async getAllCoupons() {
        const list = await this.getKeyPair('publichat_coupons_list') || [];
        return list;
    },

    // クーポンをリストに追加（重複は上書き）
    async addCouponToList(couponObj) {
        let list = await this.getAllCoupons();
        list = list.filter(c => c.hash !== couponObj.hash);
        list.push(couponObj);
        await this.saveKeyPair('publichat_coupons_list', list);
    },

    // リストからクーポンを削除
    async removeCouponFromList(hash) {
        let list = await this.getAllCoupons();
        list = list.filter(c => c.hash !== hash);
        await this.saveKeyPair('publichat_coupons_list', list);
    },
    // --- 追加: 無効になったゲストトークンの掃除 ---
    async removeInviteToken(deadToken) {
        let tokens = await this.getKeyPair('my_invite_tokens') || [];
        const initialLength = tokens.length;
        tokens = tokens.filter(t => t !== deadToken);
        if (tokens.length !== initialLength) {
            await this.saveKeyPair('my_invite_tokens', tokens);
        }
    },

    // アクティブなセッション情報をクリア
    async clearActiveContext() {
        await this.saveKeyPair('publichat_coupon_hash', null);
        await this.saveKeyPair('publichat_host_email', null);
        await this.saveKeyPair('publichat_coupon_exp', null);
        await this.saveKeyPair('publichat_coupon_title', null); // ★追加
    },

    // ★追加: データベース全体を削除（初期化）
    async clearAllData() {
        return new Promise((resolve, reject) => {
            const request = indexedDB.deleteDatabase(DB_NAME);
            request.onsuccess = () => resolve();
            request.onerror = () => reject(request.error);
            request.onblocked = () => {
                console.warn("DB削除がブロックされました。");
                resolve();
            };
        });
    }
};