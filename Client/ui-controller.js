// ============================================================
// ui-controller.js
// 画面の表示切り替えと初期化ロジックを管理
// ============================================================

import { Config } from './libs/config.js'; // ★追加: 設定ファイルのインポート
import { CryptoHash } from './crypto-hash.js';
import { CryptoKX } from './crypto-kx.js';
import { Utils } from './crypto-service.js';
import { KeyStore } from './key-store.js';
import { CryptoCipher } from './crypto-cipher.js';
import { FileTransferService } from './file-transfer-service.js';

// --- 設定値の参照 (Configから取得) ---
const ENTRY_TYPE_HYBRID_PQC = Config.ENTRY_TYPE_HYBRID_PQC;
const FILE_V2_MAGIC = Config.FILE_V2_MAGIC;
const HYBRID_ALGO = Config.HYBRID_ALGO;
const API_BASE_URL = Config.API_BASE_URL;

// --- 状態変数 ---
let currentMaxFileSizeBytes = Config.DEFAULT_MAX_FILE_SIZE_BYTES;
let currentUsedStorageBytes = 0;
let currentMaxStorageBytes = Config.DEFAULT_MAX_STORAGE_BYTES;

// ★追加: 認証待ち時にハッシュを保持するグローバル変数
let pendingHostHash = null;

// --- UI要素を保持するオブジェクト ---
let UI = {};

function escapeHtml(str) {
    if (!str) return "";
    return String(str).replace(/[&<>"']/g, function (m) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
}

// ★追加: 安全なDOM構築のためのヘルパー関数（エラー耐性強化版）
function el(tag, attributes, ...children) {
    const element = document.createElement(tag);

    // attributes の指定が省略され、第2引数に直接文字列やDOM要素が渡された場合の救済処理
    if (
        typeof attributes === 'string' ||
        typeof attributes === 'number' ||
        attributes instanceof Node ||
        Array.isArray(attributes)
    ) {
        children.unshift(attributes);
        attributes = {};
    }

    // null や undefined が渡された場合のエラーを防ぐ
    const attrs = attributes || {};

    for (const [key, value] of Object.entries(attrs)) {
        if (key === 'className') {
            element.className = value;
        } else if (key === 'dataset') {
            // data-* 属性の設定
            if (value && typeof value === 'object') {
                for (const [dataKey, dataValue] of Object.entries(value)) {
                    if (dataValue !== null && dataValue !== undefined) {
                        element.dataset[dataKey] = dataValue;
                    }
                }
            }
        } else if (key === 'style') {
            if (value !== null && value !== undefined) {
                element.setAttribute('style', value);
            }
        } else if (value !== null && value !== undefined) {
            element.setAttribute(key, value);
        }
    }

    // childrenのフラット化（配列が渡された場合にも対応）
    const appendChildren = (kids) => {
        for (const child of kids) {
            if (child === null || child === undefined) continue;

            if (Array.isArray(child)) {
                // 配列がネストしている場合は再帰的に展開
                appendChildren(child);
            } else if (typeof child === 'string' || typeof child === 'number') {
                // 文字列はテキストノードとして追加されるため、自動的にエスケープされXSSを防げます
                element.appendChild(document.createTextNode(String(child)));
            } else if (child instanceof Node) {
                element.appendChild(child);
            } else {
                // 予期せぬオブジェクトが来た場合も安全なテキストとして処理
                element.appendChild(document.createTextNode(String(child)));
            }
        }
    };

    appendChildren(children);

    return element;
}

// 共通：コンテキスト設定
async function setActiveHostContext(hash, email, exp, title) { // ★引数にtitleを追加
    await KeyStore.saveKeyPair('publichat_coupon_hash', hash);
    await KeyStore.saveKeyPair('publichat_host_email', email);
    await KeyStore.saveKeyPair('publichat_coupon_exp', exp);
    await KeyStore.saveKeyPair('publichat_coupon_title', title || null); // ★追加
}
// UI：セレクターの更新
async function refreshCouponSelector() {
    const selector = document.getElementById('coupon-selector');
    if (!selector) return;

    const coupons = await KeyStore.getAllCoupons();
    const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
    const guestEmail = await KeyStore.getKeyPair('publichat_guest_email'); // ★追加: ゲストの登録情報を取得

    const expDisplay = document.getElementById('host-exp-display'); // ※実際の有効期限表示のIDに合わせてください

    if (coupons.length >= 1 || guestEmail) {
        selector.style.display = 'block';
        selector.innerHTML = '';

        // 1. ホスト（クーポン）の選択肢を追加
        coupons.forEach(c => {
            const opt = document.createElement('option');
            opt.value = c.hash;

            // ★変更: タイトルがあれば「タイトル (メールアドレス)」の形式にする
            const safeEmail = c.email || "アドレス未登録";
            const displayEmail = safeEmail.length > 20 ? safeEmail.substring(0, 17) + '...' : safeEmail;
            const displayText = c.title ? `${c.title} (${displayEmail})` : displayEmail;

            // ★追加: 認証数(端末数)の表示
            const keysCountText = c.publicKeysCount ? ` [🔑: ${c.publicKeysCount}]` : "";

            // 視認性を高めるため王冠マークなどをつける
            opt.textContent = "👑 " + displayText + keysCountText;
            if (c.hash === currentHash) opt.selected = true;
            selector.appendChild(opt);
        });

        // 2. ★追加: ゲストモードの選択肢を追加
        if (guestEmail) {
            const optGuest = document.createElement('option');
            optGuest.value = "_GUEST_";
            optGuest.textContent = "👤 " + (guestEmail.length > 20 ? guestEmail.substring(0, 17) + '...' : guestEmail);
            // ホストのハッシュがない（＝クリアされている）場合はゲストモードと判定
            if (!currentHash) optGuest.selected = true;
            selector.appendChild(optGuest);
        }

        // 3. 新規追加オプション
        const addNewOpt = document.createElement('option');
        addNewOpt.value = "_ADD_NEW_";
        addNewOpt.textContent = "+ 新しいクーポンを追加";
        selector.appendChild(addNewOpt);
    } else {
        selector.style.display = 'none';
        if (!guestEmail && expDisplay) {
            expDisplay.style.display = 'none';
            expDisplay.textContent = '';
        }
    }
}



// 相互招待（ホスト間）の登録ロジック
async function registerExistingHostKey(inviteToken, email, hostHash) {
    try {
        const serializedKey = await KeyStore.getKeyPair(email);
        const myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
        const pubKeyRaw = await CryptoKX.exportPubRaw(myKeyPair);
        const pubKeyB64 = Utils.b64urlEncode(pubKeyRaw);

        const res = await fetch(`${API_BASE_URL}/register-key`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                inviteToken: inviteToken,
                publicKey: pubKeyB64,
                email: email,
                isHostMode: true
            })
        });

        // ★修正: サーバーから返されたエラー内容を表示できるようにする
        if (!res.ok) {
            let errorMsg = "接続に失敗しました。";
            try {
                const errData = await res.json();
                if (errData.error) errorMsg = errData.error;
            } catch (e) { }
            throw new Error(errorMsg);
        }

        // ★修正: ホスト間登録完了後はキャッシュトークンをクリアする
        await KeyStore.saveKeyPair('last_invite_token', null);

        alert("コンタクトの登録が完了しました！");
        await setupDashboard(true);
    } catch (err) {
        alert("エラー: " + err.message);
    }
}

// ★追加：クーポン切り替えイベントをバインドする関数
function bindCouponSelectorEvent() {
    const selector = document.getElementById('coupon-selector');
    if (!selector) return;

    selector.addEventListener('change', async (e) => {
        const val = e.target.value;
        if (!val) return;

        if (val === "_ADD_NEW_") {
            // 新規追加時はログイン画面へ戻す
            showSection('login');
            if (UI.couponInput) UI.couponInput.value = '';
            return;
        }

        // ★追加: ゲストモードが選択された場合
        if (val === "_GUEST_") {
            await KeyStore.clearActiveContext(); // 現在のホストコンテキストをクリア（リストからは消えません）
            await setupDashboard(false);         // ゲストとしてダッシュボードを再構築
            return;
        }

        // ホストモードが選択された場合
        const coupons = await KeyStore.getAllCoupons();
        const target = coupons.find(c => c.hash === val);
        if (target) {
            await setActiveHostContext(target.hash, target.email, target.exp, target.title); // ★引数追加
            await setupDashboard(true);
        }
    });
}

// ★追加: 管理メニューのイベント処理
function bindManageEvents() {
    const manageBtn = document.getElementById('manage-btn');
    const manageModal = document.getElementById('manage-modal');
    const manageCloseBtn = document.getElementById('manage-close-btn');

    const deleteHostBtn = document.getElementById('manage-delete-host-btn');
    const deleteGuestBtn = document.getElementById('manage-delete-guest-btn');
    const revokeOthersBtn = document.getElementById('manage-revoke-others-btn');
    const clearAllBtn = document.getElementById('manage-clear-all-btn');

    if (manageBtn) {
        manageBtn.onclick = async () => {
            const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');

            // 現在の状態（ホストかゲストか）に応じて表示するボタンを切り替える
            if (currentHash) {
                if (deleteHostBtn) deleteHostBtn.style.display = 'block';
                if (deleteGuestBtn) deleteGuestBtn.style.display = 'none';
                if (revokeOthersBtn) revokeOthersBtn.style.display = 'block';
            } else {
                if (deleteHostBtn) deleteHostBtn.style.display = 'none';
                if (deleteGuestBtn) deleteGuestBtn.style.display = 'block';
                if (revokeOthersBtn) revokeOthersBtn.style.display = 'none';
            }
            manageModal.style.display = 'flex';
        };
    }

    if (manageCloseBtn) {
        manageCloseBtn.onclick = () => {
            manageModal.style.display = 'none';
        };
    }

    if (deleteHostBtn) {
        deleteHostBtn.onclick = async () => {
            const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
            if (!currentHash) return;
            if (!confirm("このアカウントの認証をこの端末から削除しますか？")) return;

            await KeyStore.removeCouponFromList(currentHash);
            const remaining = await KeyStore.getAllCoupons();
            if (remaining.length > 0) {
                await setActiveHostContext(remaining[0].hash, remaining[0].email, remaining[0].exp, remaining[0].title);
                await setupDashboard(true);
            } else {
                await KeyStore.clearActiveContext();
                const guestEmail = await KeyStore.getKeyPair('publichat_guest_email');
                if (guestEmail) {
                    await setupDashboard(false);
                } else {
                    showSection('login');
                    await refreshCouponSelector();
                    const badge = document.getElementById('user-role-badge');
                    if (badge) {
                        badge.style.display = 'none';
                        badge.textContent = '';
                    }
                }
            }
            manageModal.style.display = 'none';
        };
    }

    if (deleteGuestBtn) {
        deleteGuestBtn.onclick = async () => {
            const guestEmail = await KeyStore.getKeyPair('publichat_guest_email');
            if (!guestEmail) return;

            if (!confirm("ゲストアカウントをこのブラウザおよびサーバーから完全に削除しますか？\n（再度利用するにはホストからの再招待が必要です）")) return;

            const originalText = deleteGuestBtn.innerText;
            deleteGuestBtn.innerText = "削除中...";
            deleteGuestBtn.disabled = true;

            const guestToken = await KeyStore.getKeyPair('last_invite_token');
            if (guestToken) {
                try {
                    const res = await fetch(`${API_BASE_URL}/contact?recordId=${encodeURIComponent(guestToken)}`, {
                        method: "DELETE",
                        headers: { "Authorization": `Bearer ${guestToken}` }
                    });

                    if (!res.ok) {
                        if (res.status === 404) {
                            console.warn("対象のエントリーは既にサーバーから削除されていました。削除成功として扱います。");
                        } else {
                            throw new Error("削除に失敗しました。");
                        }
                    }
                    alert("削除が完了しました。");

                    loadRecipients(false);
                    if (UI.recipientSelect) UI.recipientSelect.value = "";
                } catch (e) {
                    console.error("サーバー削除エラー:", e);
                }
            }

            await KeyStore.saveKeyPair('last_invite_token', null);
            await KeyStore.saveKeyPair('publichat_guest_email', null);
            await KeyStore.saveKeyPair('publichat_guest_exp', null);

            await KeyStore.clearActiveContext();

            deleteGuestBtn.innerText = originalText;
            deleteGuestBtn.disabled = false;
            manageModal.style.display = 'none';

            const remaining = await KeyStore.getAllCoupons();
            if (remaining.length > 0) {
                await setActiveHostContext(remaining[0].hash, remaining[0].email, remaining[0].exp, remaining[0].title);
                await setupDashboard(true);
            } else {
                showSection('login');
                await refreshCouponSelector();
                const badge = document.getElementById('user-role-badge');
                if (badge) {
                    badge.style.display = 'none';
                    badge.textContent = '';
                }
            }
        };
    }

    if (revokeOthersBtn) {
        revokeOthersBtn.onclick = async () => {
            if (!confirm("この端末以外のすべての認証（他のブラウザや端末の鍵）を無効化しますか？\n他の端末からは通信できなくなります。")) return;

            revokeOthersBtn.disabled = true;
            revokeOthersBtn.innerText = "処理中...";

            try {
                const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
                const hostEmail = await KeyStore.getKeyPair('publichat_host_email');
                const serializedKey = await KeyStore.getKeyPair(hostEmail);

                if (!serializedKey) throw new Error("この端末の鍵が見つかりません。");

                const myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
                const pubKeyRaw = await CryptoKX.exportPubRaw(myKeyPair);
                const pubKeyB64 = Utils.b64urlEncode(pubKeyRaw);

                const res = await fetch(`${API_BASE_URL}/revoke-other-keys`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "Authorization": `Bearer ${currentHash}`
                    },
                    body: JSON.stringify({ currentPublicKey: pubKeyB64 })
                });

                if (!res.ok) {
                    throw new Error("他の端末の認証削除に失敗しました。");
                }
                // ★追加: 自分の認証だけに絞られたので数を1に更新
                const coupons = await KeyStore.getAllCoupons();
                const targetIdx = coupons.findIndex(c => c.hash === currentHash);
                if (targetIdx !== -1) {
                    coupons[targetIdx].publicKeysCount = 1;
                    await KeyStore.saveKeyPair('publichat_coupons_list', coupons);
                    refreshCouponSelector();
                }

                alert("この端末以外の認証をすべて削除しました。");
            } catch (err) {
                alert("エラー: " + err.message);
            } finally {
                revokeOthersBtn.disabled = false;
                revokeOthersBtn.innerText = "この端末以外すべての認証を削除";
                manageModal.style.display = 'none';
            }
        };
    }

    if (clearAllBtn) {
        clearAllBtn.onclick = async () => {
            if (!confirm("この端末に記憶されているすべてのデータ（鍵、セッション等）を完全に初期化しますか？\nこの操作は元に戻せません。")) return;

            try {
                await KeyStore.clearAllData();
                alert("初期化が完了しました。ページを再読み込みします。");
                location.reload();
            } catch (err) {
                alert("初期化中にエラーが発生しました。");
            }
        };
    }
}


function refreshUIElements() {
    UI = {
        sections: {
            login: document.getElementById('login-section'),
            onboarding: document.getElementById('onboarding-section'),
            dashboard: document.getElementById('dashboard-section'),
            verification: document.getElementById('verification-section') // ★追加
        },
        loginBtn: document.getElementById('login-btn'),
        couponInput: document.getElementById('coupon-input'),
        verificationTokenInput: document.getElementById('verification-token-input'), // ★追加
        verifyBtn: document.getElementById('verify-btn'), // ★追加
        backToLoginBtn: document.getElementById('back-to-login-btn'), // ★追加
        initAppBtn: document.getElementById('init-app-btn'), // ★追加: ログイン画面の初期化ボタン
        generateKeysBtn: document.getElementById('generate-keys-btn'),
        keyGenProgress: document.getElementById('key-gen-progress'),
        guestEmail: document.getElementById('guest-email'),
        inviteArea: document.getElementById('invite-area'),
        inboxList: document.getElementById('inbox-list'),
        fileInput: document.getElementById('file-input'),
        messageInput: document.getElementById('message-input'),
        sendBtn: document.getElementById('send-btn'),
        sendInviteBtn: document.getElementById('send-invite-btn'),
        recipientSelect: document.getElementById('recipient-select'),
        deleteContactBtn: document.getElementById('delete-contact-btn'),
        inviteEmail: document.getElementById('invite-email'),
        manageBtn: document.getElementById('manage-btn') // ★追加
    };
}

function showSection(sectionName) {
    console.log(`画面切り替え要求: ${sectionName}`);
    refreshUIElements();

    Object.keys(UI.sections).forEach(name => {
        const sec = UI.sections[name];
        if (sec) {
            if (name === sectionName) {
                sec.classList.add('active');
                sec.style.display = 'block';
            } else {
                sec.classList.remove('active');
                sec.style.display = 'none';
            }
        }
    });
}

// 初期化関数
async function init() {
    console.log("アプリ初期化中...");
    try {
        const capabilities = await CryptoKX.detectCapabilities();

        // ★追加: 暗号化通信が利用可能かどうかを判定し、ログイン・オンボーディング画面に表示
        const isCryptoAvailable = capabilities && capabilities.length > 0;
        const statusText = isCryptoAvailable ? "✅ お使いのブラウザでシステムをご利用になれます" : "❌ お使いのブラウザではシステムをご利用になれません";
        const statusColor = isCryptoAvailable ? "#2e7d32" : "#c62828";

        const loginStatus = document.getElementById('login-crypto-status');
        if (loginStatus) {
            loginStatus.textContent = statusText;
            loginStatus.style.color = statusColor;
        }

        const onboardingStatus = document.getElementById('onboarding-crypto-status');
        if (onboardingStatus) {
            onboardingStatus.textContent = statusText;
            onboardingStatus.style.color = statusColor;
        }

        refreshUIElements();

        const urlParams = new URLSearchParams(window.location.search);
        let inviteTokenUrl = urlParams.get('invite'); // URLパラメータからの取得を明示

        // 現在のホスト情報を取得
        const currentHostHash = await KeyStore.getKeyPair('publichat_coupon_hash');
        const currentHostEmail = await KeyStore.getKeyPair('publichat_host_email');

        // ★修正点A: URLから直接招待リンクを踏んだ場合のみ、相互招待の承諾ダイアログを出す
        if (inviteTokenUrl && currentHostHash && currentHostEmail) {
            const confirmConnect = confirm(`${currentHostEmail} としてこの招待を承諾し、コンタクトリストに登録しますか？`);
            if (confirmConnect) {
                await registerExistingHostKey(inviteTokenUrl, currentHostEmail, currentHostHash);
                window.history.replaceState({}, document.title, window.location.pathname);
                return;
            }
        }

        // ★修正点B: ホストとしてログイン中の場合は、ゲスト用処理を完全にスキップしてダッシュボードへ
        if (currentHostHash && currentHostEmail) {
            console.log("ホストセッションを確認しました。ダッシュボードを表示します。");
            await setupDashboard(true);
            bindCouponSelectorEvent();
            bindManageEvents(); // ★追加
            return;
        }

        // --- 以下、ゲストまたは未ログイン時の処理 ---
        let inviteToken = inviteTokenUrl || await KeyStore.getKeyPair('last_invite_token');




        if (inviteToken) {
            console.log("招待リンクからのアクセス:", inviteToken);

            // ★追加: 既にホストとしてログインしているか確認 (相互招待の検知)
            const currentHostHash = await KeyStore.getKeyPair('publichat_coupon_hash');
            const currentHostEmail = await KeyStore.getKeyPair('publichat_host_email');

            if (currentHostHash && currentHostEmail) {
                const confirmConnect = confirm(`${currentHostEmail} としてこの招待を承諾し、コンタクトリストに登録しますか？`);
                if (confirmConnect) {
                    await registerExistingHostKey(inviteToken, currentHostEmail, currentHostHash);
                    // URLパラメータをクリアしてリロード（二重処理防止）
                    window.history.replaceState({}, document.title, window.location.pathname);
                    return;
                }
            }

            let tokens = await KeyStore.getKeyPair('my_invite_tokens') || [];
            if (!tokens.includes(inviteToken)) {
                tokens.push(inviteToken);
                await KeyStore.saveKeyPair('my_invite_tokens', tokens);
            }

            const guestEmail = await KeyStore.getKeyPair('publichat_guest_email');
            let hasValidKeyData = false;

            if (guestEmail) {
                let serializedKey = await KeyStore.getKeyPair(guestEmail);
                let keyPair = null;

                if (serializedKey) {
                    try {
                        console.log("既存の鍵データの復元を試みます...");
                        keyPair = await CryptoKX.deserializeKeyPair(serializedKey);

                        // 既存の鍵に ML-KEM 鍵が含まれていない場合は再生成させる
                        if (keyPair && !keyPair.mlkem) {
                            throw new Error("既存の鍵データに ML-KEM 鍵が含まれていません。");
                        }
                        hasValidKeyData = true;
                    } catch (err) {
                        console.warn("保存されていたゲスト鍵データが破損しています。再生成します。", err);
                        serializedKey = null;
                    }
                }

                if (!serializedKey) {
                    console.log("新規にマスターキーを生成します...");
                    // ゲスト（受信側）として鍵を生成するため isOfferer を true に設定
                    keyPair = await CryptoKX.genECDH(HYBRID_ALGO, true);
                    serializedKey = await CryptoKX.serializeKeyPair(keyPair);
                    await KeyStore.saveKeyPair(guestEmail, serializedKey);
                }
            }

            if (hasValidKeyData) {
                console.log("既存の正常なゲスト鍵を発見しました。");

                await KeyStore.saveKeyPair('last_invite_token', inviteToken);

                // ★追加: 新しいホストからの招待リンクを踏んだ場合、既存の鍵でサイレントに登録を済ませる
                try {
                    const myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
                    const pubKeyRaw = await CryptoKX.exportPubRaw(myKeyPair);
                    const pubKeyB64 = Utils.b64urlEncode(pubKeyRaw);
                    const res = await fetch(`${API_BASE_URL}/register-key`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            inviteToken: inviteToken,
                            publicKey: pubKeyB64,
                            email: guestEmail
                        })
                    });

                    if (!res.ok) {
                        const err = await res.json();
                        // 既に登録済みのエラー(403)は、ページリロード時などにも出る正常な挙動のため無視する
                        if (err.error !== "この招待リンクは既に鍵が登録されています。鍵を更新する場合はホストに再招待を依頼してください。") {
                            alert(`新しいホスト（送信先）への自動登録に失敗しました:\n${err.error}`);
                        }
                    }
                } catch (e) {
                    console.warn("バックグラウンド鍵登録スキップ:", e);
                }
                await setupDashboard(false, inviteToken);
                if (inviteTokenUrl) {
                    window.history.replaceState({}, document.title, window.location.pathname);
                }
            } else {
                console.log("ゲスト鍵が未生成、または破棄されました。オンボーディングを表示します。");
                showSection('onboarding');
            }
        } else {
            const savedHash = await KeyStore.getKeyPair('publichat_coupon_hash');
            if (savedHash) {
                console.log("ホストセッションを確認しました。");

                const hostEmail = await KeyStore.getKeyPair('publichat_host_email');
                if (hostEmail) {
                    let serializedKey = await KeyStore.getKeyPair(hostEmail);
                    if (!serializedKey) {
                        console.log("新規にマスターキー(ホスト用)を生成します...");
                        const myKeyPair = await CryptoKX.genECDH(HYBRID_ALGO, true);
                        serializedKey = await CryptoKX.serializeKeyPair(myKeyPair);
                        await KeyStore.saveKeyPair(hostEmail, serializedKey);
                    }
                }
                await setupDashboard(true);
            } else {
                const remainingCoupons = await KeyStore.getAllCoupons();
                if (remainingCoupons && remainingCoupons.length > 0) {
                    console.log("保存されているクーポンから自動復帰します...");
                    const next = remainingCoupons[0];
                    await setActiveHostContext(next.hash, next.email, next.exp, next.title); // ★引数追加

                    // 鍵の復元・生成
                    let serializedKey = await KeyStore.getKeyPair(next.email);
                    if (!serializedKey) {
                        const myKeyPair = await CryptoKX.genECDH(HYBRID_ALGO, true);
                        serializedKey = await CryptoKX.serializeKeyPair(myKeyPair);
                        await KeyStore.saveKeyPair(next.email, serializedKey);
                    }
                    await setupDashboard(true);
                } else {
                    console.log("ログイン画面を表示します。");
                    showSection('login');
                    await refreshCouponSelector(); // 念のためセレクターを最新化(削除されたゲストを消すため)
                }
            }
        }

        // ★追加: セレクトボックスと管理メニューのイベントリスナーを登録
        bindCouponSelectorEvent();
        bindManageEvents();

    } catch (err) {
        console.error("初期化エラー:", err);
    }
}

async function setupDashboard(isHost, inviteToken = null) {
    console.log(`ダッシュボードセットアップ開始 (Host: ${isHost})`);
    showSection('dashboard');

    await refreshCouponSelector();

    const manageBtn = document.getElementById('manage-btn'); // ★追加

    if (isHost) {
        if (manageBtn) manageBtn.style.display = 'inline-block';
    } else {
        if (manageBtn) manageBtn.style.display = 'inline-block';
    }

    const badge = document.getElementById('user-role-badge');
    if (badge) {
        badge.style.display = 'inline-block';
        if (isHost) {
            const hostEmail = await KeyStore.getKeyPair('publichat_host_email') || '';
            const expTimestamp = await KeyStore.getKeyPair('publichat_coupon_exp');
            let expStr = "無期限";
            if (expTimestamp) {
                expStr = new Date(expTimestamp * 1000).toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) + " まで";
            }
            badge.innerText = `有効期限: ${expStr}`;
            badge.style.backgroundColor = '#1976d2';
            badge.style.color = '#fff';
        } else {
            const guestEmail = await KeyStore.getKeyPair('publichat_guest_email') || '';
            const expTimestamp = await KeyStore.getKeyPair('publichat_guest_exp');

            // ★修正: 保存されている期限があれば表示、なければロード完了まで「計算中...」とする
            let expStr = "計算中...";
            if (expTimestamp) {
                expStr = new Date(expTimestamp * 1000).toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) + " まで";
            }
            badge.innerText = `有効期限: ${expStr}`;
            badge.style.backgroundColor = '#388e3c';
            badge.style.color = '#fff';
        }
    }

    if (isHost) {
        UI.inviteArea.style.display = 'block';
        UI.inboxList.innerHTML = '<p>送受信したファイルはありません。</p>';
        loadRecipients(true);
        const hostToken = await KeyStore.getKeyPair('publichat_coupon_hash');
        loadInbox(hostToken);
    } else {
        UI.inviteArea.style.display = 'none';
        loadRecipients(false);
        const token = inviteToken || await KeyStore.getKeyPair('last_invite_token');
        if (token) loadInbox(token);
    }
}

async function loadRecipients(isHost) {
    try {
        UI.recipientSelect.innerHTML = '<option value="">-- 送信先を選択 --</option>';
        if (isHost) {
            const token = await KeyStore.getKeyPair('publichat_coupon_hash');
            const res = await fetch(`${API_BASE_URL}/users`, {
                headers: { "Authorization": `Bearer ${token}` },
                cache: 'no-store'
            });
            if (res.status === 401) {
                await KeyStore.saveKeyPair('publichat_coupon_hash', null);
                await KeyStore.saveKeyPair('last_invite_token', null);
                location.reload();
                return;
            }

            if (!res.ok) throw new Error("ユーザー一覧の取得に失敗しました。");
            const data = await res.json();
            data.users.forEach(user => {
                const option = document.createElement('option');
                option.value = JSON.stringify({
                    publicKeys: user.publicKeys && user.publicKeys.length > 0 ? user.publicKeys : [user.publicKey], // ★変更
                    recipientToken: user.inviteToken,
                    recordId: user.recordId
                });
                const displayEmail = user.email || user.inviteToken.substring(0, 8) + '...';

                // ★修正: バックエンドから来た role に応じてアイコンを付与
                const icon = user.role === 'HOST' ? '👑 ' : '👤 ';
                option.textContent = icon + (user.title ? `${user.title} (${displayEmail})` : displayEmail);

                UI.recipientSelect.appendChild(option);
            });
        } else {
            const tokens = await KeyStore.getKeyPair('my_invite_tokens') || [];
            if (tokens.length === 0) return;

            const guestToken = await KeyStore.getKeyPair('last_invite_token');
            if (!guestToken) return;

            const res = await fetch(`${API_BASE_URL}/hosts`, {
                method: "POST",
                // ★修正: ゲストの認証トークン(Authorizationヘッダー)を追加
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${guestToken}`
                },
                body: JSON.stringify({ inviteTokens: tokens })
            });
            if (!res.ok) throw new Error("ホスト一覧の取得に失敗しました。");
            const data = await res.json();
            data.hosts.forEach(host => {
                const option = document.createElement('option');
                option.value = JSON.stringify({
                    publicKeys: host.publicKeys && host.publicKeys.length > 0 ? host.publicKeys : [host.publicKey], // ★変更
                    recipientToken: host.hostHash,
                    myToken: host.inviteToken
                });

                // ★修正: ゲストから見た送信先は常にホストなので王冠アイコンを付与
                const icon = '👑 ';
                option.textContent = icon + (host.title ? `${host.title} (${host.email})` : `ホスト: ${host.email}`);

                UI.recipientSelect.appendChild(option);
            });
        }
    } catch (e) {
        console.error("送信先ロードエラー:", e);
    }
}

// 送信ボタンのクリックイベント
document.addEventListener('click', async (e) => {
    if (e.target.id === 'send-btn') {
        const recipientValue = UI.recipientSelect.value;
        if (!recipientValue) return alert("送信先を選択してください。");

        const parsed = JSON.parse(recipientValue);
        // ★修正: parsed.publicKey が存在しない場合、publicKeys配列の先頭要素を取得するよう変更
        const bPubB64 = parsed.publicKey || (parsed.publicKeys && parsed.publicKeys.length > 0 ? parsed.publicKeys[0] : null);
        const publicKeysB64 = parsed.publicKeys || [parsed.publicKey]; // ★配列を取得
        const recipientToken = parsed.recipientToken;

        const fileInput = UI.fileInput;
        const message = UI.messageInput.value;

        if (!bPubB64) {
            alert("送信先を選択してください。");
            return;
        }
        if (!fileInput.files.length && !message) {
            alert("ファイルを選択するか、メッセージを入力してください。");
            return;
        }
        // ★追加: ファイルのサイズ上限とストレージ容量の事前チェック
        const files = fileInput.files;
        let totalSendSize = 0;
        for (let i = 0; i < files.length; i++) {
            totalSendSize += files[i].size;
            // ★変更: ハードコードの MAX_FILE_SIZE_MB ではなく、APIから取得した currentMaxFileSizeBytes を使用
            if (files[i].size > currentMaxFileSizeBytes) {
                const maxMB = currentMaxFileSizeBytes / (1024 * 1024);
                alert(`「${files[i].name}」のファイルサイズが上限（${maxMB}MB）を超えています。`);
                return;
            }
        }

        // 合計ストレージ容量のチェック
        if (currentUsedStorageBytes + totalSendSize > currentMaxStorageBytes) {
            alert(`ストレージ容量の上限を超えるため送信できません。不要な送信済みファイルを削除して空き容量を確保してください。`);
            return;
        }
        const file = fileInput.files[0];
        UI.sendBtn.disabled = true;
        UI.sendBtn.innerText = "送信中...";

        try {
            console.log("暗号化プロセスを開始します...");
            const files = fileInput.files;
            const itemsCount = Math.max(1, files.length);

            for (let i = 0; i < itemsCount; i++) {
                const file = files.length > 0 ? files[i] : null;
                const currentMessage = message;

                if (!file && !currentMessage) continue;

                // ui-controllerはUI状態の管理に徹し、実際の処理はServiceに委譲します
                const isHostUser = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
                const token = isHostUser ? await KeyStore.getKeyPair('publichat_coupon_hash') : parsed.myToken;

                await FileTransferService.processSingleUpload(
                    file,
                    currentMessage,
                    publicKeysB64,
                    recipientToken,
                    token,
                    i,
                    itemsCount
                );
            }

            alert("送信が完了しました！");

            UI.messageInput.value = "";
            UI.fileInput.value = "";
            UI.fileInput.dispatchEvent(new Event('change')); // ★追加: ファイルクリア状態をドロップゾーンUIに通知する

            // ★追加: 送信完了後、自動的に送受信箱を最新状態に更新する
            const isHostUserForReload = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
            const tokenForReload = isHostUserForReload ? await KeyStore.getKeyPair('publichat_coupon_hash') : await KeyStore.getKeyPair('last_invite_token');
            if (tokenForReload) {
                await loadInbox(tokenForReload);
            }
        } catch (e) {
            console.error("送信エラー:", e);
            alert("送信処理中にエラーが発生しました: " + e.message);
        } finally {
            UI.sendBtn.disabled = false;
            UI.sendBtn.innerText = "送信";
        }
    }
});

// Aさんのログイン処理
document.addEventListener('click', async (e) => {
    if (e.target.id === 'login-btn') {
        const code = UI.couponInput.value;
        if (!code) {
            alert("クーポンコードを入力してください。");
            return;
        }

        console.log("ログイン処理を開始します...");
        UI.loginBtn.disabled = true;
        UI.loginBtn.innerText = "認証中...";

        // ★追加: 入力欄をクリア
        UI.couponInput.value = '';

        try {
            const { roomKeyHashB64 } = await CryptoHash.computeRoomKeyHash(code);

            const res = await fetch(`${API_BASE_URL}/auth`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ hash: roomKeyHashB64 })
            });

            if (!res.ok) throw new Error("無効なクーポンコードです。");

            const data = await res.json();

            // ★追加: 認証待ちステータスの場合の処理
            if (data.status === "pending_verification") {
                // ハッシュを一時保存して認証画面へ
                pendingHostHash = roomKeyHashB64;
                showSection('verification');
                return;
            }

            // data.status === "ok" の場合、これ以降を実行
            await completeHostLogin(data, roomKeyHashB64);
        } catch (e) {
            console.error(e);
            alert(e.message);
        } finally {
            UI.loginBtn.disabled = false;
            UI.loginBtn.innerText = "参加";
        }
    }

    // ★追加: 認証確認ボタンの処理
    if (e.target.id === 'verify-btn') {
        const token = UI.verificationTokenInput.value;
        if (!token) {
            alert("認証コードを入力してください。");
            return;
        }
        if (!pendingHostHash) {
            alert("認証セッションが無効です。最初からやり直してください。");
            showSection('login');
            return;
        }

        UI.verifyBtn.disabled = true;
        UI.verifyBtn.innerText = "確認中...";

        try {
            const res = await fetch(`${API_BASE_URL}/verify-host`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ hash: pendingHostHash, token: token })
            });

            if (!res.ok) {
                const err = await res.json();
                throw new Error(err.error || "認証に失敗しました。");
            }

            // ★追加: 認証成功後、入力欄をクリア
            UI.verificationTokenInput.value = '';

            const data = await res.json();
            await completeHostLogin(data, pendingHostHash);
            pendingHostHash = null; // 使い終わったらクリア

        } catch (err) {
            alert(err.message);
        } finally {
            UI.verifyBtn.disabled = false;
            UI.verifyBtn.innerText = "認証する";
        }
    }

    // ★追加: 認証画面からの戻るボタン処理
    if (e.target.id === 'back-to-login-btn') {
        pendingHostHash = null;
        showSection('login');
    }

    // ★追加: ログイン画面の初期化ボタン処理
   if (e.target.id === 'init-app-btn') {
        if (!confirm("この端末に記憶されているすべてのデータ（鍵、セッション等）を完全に初期化しますか？\nこの操作は元に戻せません。")) return;

        try {
            await KeyStore.clearAllData();
            alert("初期化が完了しました。ページを再読み込みします。");
            location.reload();
        } catch (err) {
            console.error("初期化エラー詳細:", err); // ★追加: エラー詳細をコンソールに出力
            alert("初期化中にエラーが発生しました。\n詳細: " + err.message); // ★変更: アラートにエラーメッセージを含める
        }
    }
});

// ★追加: ホストログイン完了後の共通処理
async function completeHostLogin(data, roomKeyHashB64) {
    const hostEmail = data.email || `host_${Date.now()}@example.com`;
    const hostTitle = data.title || null; // ★追加

    let serializedKey = await KeyStore.getKeyPair(hostEmail);
    let myKeyPair = null;

    if (serializedKey) {
        try {
            myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
            console.log("既存のマスターキー(ホスト用)を正常に復元しました。");
        } catch (err) {
            console.warn("保存されていたホスト鍵データが破損しています。再生成します。", err);
            serializedKey = null;
        }
    }

    if (!serializedKey) {
        console.log("新規にマスターキー(ホスト用)を生成します...");
        myKeyPair = await CryptoKX.genECDH(HYBRID_ALGO, true);
        serializedKey = await CryptoKX.serializeKeyPair(myKeyPair);
        await KeyStore.saveKeyPair(hostEmail, serializedKey);
    }

    const pubKeyRaw = await CryptoKX.exportPubRaw(myKeyPair);
    const pubKeyB64 = Utils.b64urlEncode(pubKeyRaw);
    const regRes = await fetch(`${API_BASE_URL}/register-host-key`, { // ★修正: const regRes = を追加
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${roomKeyHashB64}`
        },
        body: JSON.stringify({ hash: roomKeyHashB64, publicKey: pubKeyB64 })
    });

    // ★追加: サーバーのレスポンスをJSONとしてパースし、publicKeysCount を取得する
    let regData = {};
    if (regRes.ok) {
        regData = await regRes.json();
    }

    // ★修正：リストへの追加とアクティブ設定を確実に行う
    const couponObj = {
        hash: roomKeyHashB64,
        email: hostEmail,
        exp: data.exp || null,
        title: hostTitle, // ★追加
        publicKeysCount: regData.publicKeysCount || 1 // ★修正: 定義されていない変数ではなく、取得したデータを使用する
    };
    await KeyStore.addCouponToList(couponObj);
    await setActiveHostContext(couponObj.hash, couponObj.email, couponObj.exp, couponObj.title); // ★追加

    await setupDashboard(true);
}

// Bさんの鍵生成処理
document.addEventListener('click', async (e) => {
    if (e.target.id === 'generate-keys-btn') {
        const guestEmail = UI.guestEmail ? UI.guestEmail.value : null;
        if (!guestEmail) {
            alert("メールアドレスを入力してください。");
            return;
        }

        UI.generateKeysBtn.style.display = 'none';
        UI.keyGenProgress.style.display = 'block';

        try {
            const urlParams = new URLSearchParams(window.location.search);
            const inviteToken = urlParams.get('invite');

            let serializedKey = await KeyStore.getKeyPair(guestEmail);
            let keyPair = null;

            if (serializedKey) {
                try {
                    console.log("既存の鍵データの復元を試みます...");
                    keyPair = await CryptoKX.deserializeKeyPair(serializedKey);
                } catch (err) {
                    console.warn("保存されていたゲスト鍵データが破損しています。再生成します。", err);
                    serializedKey = null;
                }
            }

            if (!serializedKey) {
                console.log("新規にマスターキーを生成します...");
                keyPair = await CryptoKX.genECDH(HYBRID_ALGO, true);
                serializedKey = await CryptoKX.serializeKeyPair(keyPair);
                await KeyStore.saveKeyPair(guestEmail, serializedKey);
            }

            const pubKeyRaw = await CryptoKX.exportPubRaw(keyPair);
            const pubKeyB64 = Utils.b64urlEncode(pubKeyRaw);

            const res = await fetch(`${API_BASE_URL}/register-key`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    inviteToken: inviteToken,
                    publicKey: pubKeyB64,
                    email: guestEmail
                })
            });

            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.error || "公開鍵の登録に失敗しました。");
            }

            await KeyStore.saveKeyPair('last_invite_token', inviteToken);
            await KeyStore.saveKeyPair('publichat_guest_email', guestEmail);
            alert("システムを使用する準備が完了しました！");
            await setupDashboard(false, inviteToken);
            if (inviteToken) {
                window.history.replaceState({}, document.title, window.location.pathname);
            }
        } catch (err) {
            console.error(err);
            alert("エラー: " + err.message);
            UI.generateKeysBtn.style.display = 'block';
            UI.keyGenProgress.style.display = 'none';
        }
    }
});

// ★追加: ドロップダウン選択時に「削除」ボタンを表示・非表示する
document.addEventListener('change', async (e) => {
    if (e.target.id === 'recipient-select') {
        const isHostUser = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
        if (UI.deleteContactBtn) {
            // ホストであり、かつ有効な宛先が選択されている場合のみボタンを表示
            if (isHostUser && e.target.value) {
                UI.deleteContactBtn.style.display = 'block';
            } else {
                UI.deleteContactBtn.style.display = 'none';
            }
        }
    }
});

// ★追加: 削除ボタンクリック時の処理
document.addEventListener('click', async (e) => {
    if (e.target.id === 'delete-contact-btn') {
        const recipientValue = UI.recipientSelect.value;
        if (!recipientValue) return;

        const parsed = JSON.parse(recipientValue);
        const recordId = parsed.recordId;
        const recipientEmail = UI.recipientSelect.options[UI.recipientSelect.selectedIndex].text;

        if (!recordId) return alert("削除に必要な情報がありません。");

        // 確認ダイアログ
        if (!confirm(`${recipientEmail} を送信先リストから削除しますか？\n（ゲストユーザーの場合は、この操作によりゲストのアクセス権もシステムから完全に削除されます）`)) return;

        const token = await KeyStore.getKeyPair('publichat_coupon_hash');
        e.target.disabled = true;
        e.target.innerText = "削除中...";

        try {
            const res = await fetch(`${API_BASE_URL}/contact?recordId=${encodeURIComponent(recordId)}`, {
                method: "DELETE",
                headers: { "Authorization": `Bearer ${token}` }
            });

            if (!res.ok) throw new Error("削除に失敗しました。");
            alert("削除が完了しました。");

            // 削除完了後、送信先リストを再読み込みしてボタンを隠す
            loadRecipients(true);
            UI.recipientSelect.value = "";
            e.target.style.display = 'none';
        } catch (err) {
            console.error(err);
            alert("エラー: " + err.message);
        } finally {
            e.target.disabled = false;
            e.target.innerText = "削除";
        }
    }
});


async function loadInbox(token) {
    try {
        const headers = { "Authorization": `Bearer ${token}` };
        const res = await fetch(`${API_BASE_URL}/inbox`, {
            headers: headers,
            cache: 'no-store'
        });

        if (res.status === 401) {
            alert("セッションの有効期限が切れているか、無効なアクセスです。ページを再読み込みします。");

            const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
            if (currentHash === token) {
                // ホスト(クーポン)自体が期限切れ等の場合
                await KeyStore.removeCouponFromList(currentHash);
                await KeyStore.clearActiveContext();
            } else {
                // ゲストとしての権限が削除された・期限切れになった場合
                await KeyStore.saveKeyPair('last_invite_token', null);
                await KeyStore.saveKeyPair('publichat_guest_email', null); // ゲストの記憶を抹消
                await KeyStore.saveKeyPair('publichat_guest_exp', null);
                await KeyStore.removeInviteToken(token);
            }

            location.reload();
            return;
        }

        if (!res.ok) throw new Error("受信箱の取得に失敗しました。");

        const data = await res.json();

        // ★追加: ホストの認証数を最新化（他端末でログインした際に自動で増えるようにする）
        if (data.publicKeysCount !== undefined) {
            const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
            if (currentHash) {
                const coupons = await KeyStore.getAllCoupons();
                const targetIdx = coupons.findIndex(c => c.hash === currentHash);
                if (targetIdx !== -1 && coupons[targetIdx].publicKeysCount !== data.publicKeysCount) {
                    coupons[targetIdx].publicKeysCount = data.publicKeysCount;
                    await KeyStore.saveKeyPair('publichat_coupons_list', coupons);
                    refreshCouponSelector();
                }
            }
        }

        if (data.exp !== undefined) {
            const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
            // ゲストモードの時のみ更新する
            if (!currentHash) {
                await KeyStore.saveKeyPair('publichat_guest_exp', data.exp);
                const badge = document.getElementById('user-role-badge');
                if (badge) {
                    const guestEmail = await KeyStore.getKeyPair('publichat_guest_email') || '';
                    const expStr = data.exp ? new Date(data.exp * 1000).toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) + " まで" : "無期限";
                    badge.innerText = `有効期限: ${expStr}`;
                }
            }
        }

        // ★修正: 容量のUI表示を更新する
        if (data.usedStorageBytes !== undefined && data.maxStorageBytes !== undefined) {
            currentUsedStorageBytes = data.usedStorageBytes;
            currentMaxStorageBytes = data.maxStorageBytes;

            if (data.maxFileSizeBytes !== undefined) {
                currentMaxFileSizeBytes = data.maxFileSizeBytes;
            }

            const storageUsageDisplay = document.getElementById('storage-usage-display');
            if (storageUsageDisplay) {
                const usedMB = (currentUsedStorageBytes / (1024 * 1024)).toFixed(1);
                const maxMB = (currentMaxStorageBytes / (1024 * 1024)).toFixed(0);

                // ★修正：ホストかどうかを確認
                const currentHash = await KeyStore.getKeyPair('publichat_coupon_hash');
                storageUsageDisplay.style.color = "#666";

                if (currentHash) {
                    // ホスト：利用量 / 総容量 の形式
                    storageUsageDisplay.innerText = `(${usedMB}MB / ${maxMB}MB)`;

                    // 90%を超えたら赤色にして警告する
                    if (currentUsedStorageBytes > currentMaxStorageBytes * 0.9) {
                        storageUsageDisplay.style.color = "#d32f2f";
                    }
                } else {
                    // ゲスト：利用量のみ
                    storageUsageDisplay.innerText = `(利用量: ${usedMB}MB)`;
                }
            }
        }

        const inboxList = document.getElementById('inbox-list');
        inboxList.innerHTML = '';

        if (data.shares.length === 0) {
            // ★修正
            inboxList.innerHTML = '<p>送受信したメッセージはありません。</p>';
            return;
        }

        const isHostUser = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
        let myEmail = isHostUser ? await KeyStore.getKeyPair('publichat_host_email') : await KeyStore.getKeyPair('publichat_guest_email');
        let myKeyPair = null;
        if (myEmail) {
            const serializedKey = await KeyStore.getKeyPair(myEmail);
            if (serializedKey) myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
        }

        for (const share of data.shares) {
            const isSentByMe = (share.senderHash === token);
            const isRead = share.isRead || false; // ★追加: 既読状態を取得

            const itemDiv = document.createElement('div');
            itemDiv.style = `padding: 10px; border: 1px solid #ccc; border-radius: 4px; margin-bottom: 10px; ${isSentByMe ? 'background-color: #f9fbe7;' : ''}`;

            const dateStr = new Date(share.createdAt * 1000).toLocaleString();

            let roleLabel = isSentByMe ? "宛先" : "送信者";
            let targetStr = "不明";
            let targetIcon = "👤"; // ★追加: デフォルトはゲストアイコン
            // ★修正: 送信先リストの表示ロジックに合わせて一元化
            let targetEmail = isSentByMe ? share.recipientEmail : share.senderEmail;
            // ヘルパー関数を使う場合、自動エスケープされるため escapeHtml は不要になります
            let displayEmail = targetEmail ? targetEmail : "不明";
            let targetTitle = isSentByMe ? share.recipientTitle : share.senderTitle;
            let targetRole = isSentByMe ? share.recipientRole : share.senderRole;

            if (isHostUser) {
                targetIcon = targetRole === "HOST" ? "👑 " : "👤 ";
                targetStr = targetTitle ? `${targetTitle} (${displayEmail})` : displayEmail;
            } else {
                targetIcon = "👑 ";
                targetStr = targetTitle ? `${targetTitle} (${displayEmail})` : `ホスト: ${displayEmail}`;
            }

            const rawSuffix = share.objectKey.split('/').pop();
            const isMessageOnly = share.isMessageOnly || rawSuffix.endsWith('_msg.crypted') || rawSuffix.includes('message_only');

            let displayFileName = '添付ファイル';

            if (isMessageOnly) {
                displayFileName = '';
            } else if (!isSentByMe && share.fileNonce && myKeyPair) {
                // ★変更: 新仕様(metaCapsules)と旧仕様(単一のencName)の両方に対応
                const capsules = share.metaCapsules ? share.metaCapsules : [];
                if (share.encName && share.metaIv && share.ephemeralPub) {
                    capsules.push({
                        encNameB64: share.encName,
                        metaIvB64: share.metaIv,
                        ephemeralPubB64: share.ephemeralPub
                    });
                }

                if (capsules.length > 0) {
                    const fileNonce = Utils.b64urlDecode(share.fileNonce);
                    let decrypted = false;

                    for (const cap of capsules) {
                        try {
                            const peerPubRaw = Utils.b64urlDecode(cap.ephemeralPubB64);
                            const metaIv = Utils.b64urlDecode(cap.metaIvB64);
                            const encName = Utils.b64urlDecode(cap.encNameB64);

                            const ephemeralPubObj = await CryptoKX.importPeerPubRaw(peerPubRaw, HYBRID_ALGO);
                            const kekRaw = await CryptoKX.deriveSessionKey(myKeyPair.privateKey, ephemeralPubObj, fileNonce, HYBRID_ALGO);
                            const kekObj = await CryptoCipher.importAesKey(kekRaw);

                            const decNameBuf = await CryptoCipher.decryptAes(kekObj, metaIv, new Uint8Array(0), encName);
                            displayFileName = Utils.decodeText(new Uint8Array(decNameBuf));
                            decrypted = true;
                            break; // ★現在の鍵で復号に成功したらループを抜ける
                        } catch (e) {
                            // 別のデバイス用のデータだった場合の復号失敗は無視して次を試す
                        }
                    }

                    if (!decrypted) {
                        // どのデバイスの鍵でも復号できなかった場合のみログを出す（通常は発生しない）
                        console.info("現在のデバイスの鍵ではファイル名をオンザフライ復号できませんでした。");
                    }
                }
            } else if (isSentByMe) {
                displayFileName = '添付ファイルあり';
            }

            const btnText = isMessageOnly ? "受信" : "受信してダウンロード";

            // --- ここから el() を使った安全な DOM 構築 ---

            // 1. 宛先/送信者 行
            const roleBadge = el('span', {
                style: `background: ${isSentByMe ? '#e6ee9c' : '#e3f2fd'}; padding: 2px 6px; border-radius: 4px; font-weight: bold; font-size: 0.85em; color: ${isSentByMe ? '#827717' : '#1565c0'}; flex-shrink: 0; white-space: nowrap; margin-top: 2px;`
            }, roleLabel);

            const nameStrong = el('strong', { style: 'margin-left: 5px; word-break: break-word;' }, targetIcon + targetStr);

            const headerRow1 = el('div', { style: 'font-size: 0.9em; color: #333; margin-bottom: 5px; display: flex; align-items: flex-start;' }, roleBadge, ' ', nameStrong);

            // 2. 日時・未読/既読 行
            let readBadgeEl;
            if (isSentByMe) {
                if (isRead) {
                    readBadgeEl = el('span', { style: 'background: #e0e0e0; color: #666; padding: 2px 6px; border-radius: 4px; font-size: 0.8em; margin-right: 8px;' }, '既読');
                } else {
                    readBadgeEl = el('span', { style: 'background: #bbdefb; color: #1565c0; padding: 2px 6px; border-radius: 4px; font-size: 0.8em; margin-right: 8px;' }, '未読');
                }
            } else {
                if (!isRead) {
                    readBadgeEl = el('span', { className: 'read-badge', style: 'background: #ffcdd2; color: #c62828; padding: 2px 6px; border-radius: 4px; font-size: 0.8em; margin-right: 8px;' }, '未読');
                } else {
                    readBadgeEl = el('span', { style: 'background: #e0e0e0; color: #666; padding: 2px 6px; border-radius: 4px; font-size: 0.8em; margin-right: 8px;' }, '既読');
                }
            }

            const dateSpan = el('span', {}, `${isSentByMe ? '送信日時' : '受信日時'}: ${dateStr}`);
            const headerRow2 = el('div', { style: 'font-size: 0.85em; color: #666; margin-bottom: 8px; display: flex; align-items: center;' }, readBadgeEl, dateSpan);

            // 3. 添付ファイル情報
            let fileInfoRow = null;
            if (!isMessageOnly) {
                fileInfoRow = el('div', {}, `📎 ${displayFileName} ${isSentByMe ? '' : `(${Math.round(share.fileSize / 1024)} KB)`}`);
            }

            // 4. メッセージ表示ボックス
            const msgBoxEl = el('div', { className: 'msg-box', style: 'display:none; margin-top: 10px; padding: 10px; background: #e8eaf6; border-radius: 4px; white-space: pre-wrap; word-break: break-word;' });

            // 5. アクションボタン
            const actionBtnsArr = [];
            if (isSentByMe) {
                actionBtnsArr.push(
                    el('button', { className: 'btn delete-btn', dataset: { shareId: share.shareId }, style: 'padding: 5px 10px; font-size: 0.9em; background-color: #d32f2f;' }, '送信取消(削除)')
                );
            } else {
                actionBtnsArr.push(
                    el('button', { className: 'btn download-btn', dataset: { shareId: share.shareId, objectKey: share.objectKey }, style: 'padding: 5px 10px; font-size: 0.9em;' }, btnText),
                    el('div', { className: 'progress-msg', style: 'display:none; color: #5c6bc0; font-size: 0.9em;' }, '処理中...'),
                    el('button', { className: 'btn delete-btn', dataset: { shareId: share.shareId }, style: 'padding: 5px 10px; font-size: 0.9em; background-color: #d32f2f;' }, '削除')
                );
            }
            const actionsRowEl = el('div', { className: 'actions-row', style: 'display: flex; align-items: center; gap: 10px; margin-top: 10px;' }, ...actionBtnsArr);

            // 6. itemDiv にすべて追加
            itemDiv.appendChild(headerRow1);
            itemDiv.appendChild(headerRow2);
            if (fileInfoRow) itemDiv.appendChild(fileInfoRow);
            itemDiv.appendChild(msgBoxEl);
            itemDiv.appendChild(actionsRowEl);

            inboxList.appendChild(itemDiv);
        }



        document.querySelectorAll('.delete-btn').forEach(btn => {
            btn.onclick = async (e) => {
                if (!confirm("このメッセージとファイルを完全に削除しますか？")) return;
                const targetBtn = e.target;
                const shareId = targetBtn.getAttribute('data-share-id');
                targetBtn.disabled = true;
                try {
                    const headers = { "Authorization": `Bearer ${token}` };
                    const res = await fetch(`${API_BASE_URL}/share?shareId=${encodeURIComponent(shareId)}`, {
                        method: "DELETE",
                        headers: headers
                    });
                    if (!res.ok) throw new Error("削除に失敗しました。");
                    alert("削除が完了しました。");
                    loadInbox(token);
                } catch (err) {
                    alert("エラー: " + err.message);
                    targetBtn.disabled = false;
                }
            };
        });
        document.querySelectorAll('.download-btn').forEach(btn => {
            btn.onclick = async (e) => {
                const targetBtn = e.target;
                const shareId = targetBtn.getAttribute('data-share-id');
                const objectKey = targetBtn.getAttribute('data-object-key');
                const actionsRow = targetBtn.closest('.actions-row');
                const msgBox = actionsRow.previousElementSibling;
                const progressMsg = targetBtn.nextElementSibling;

                targetBtn.disabled = true;
                progressMsg.style.display = 'block';

                try {
                    // ★変更: サービスを経由して呼び出すように変更
                    const { message, fileData, fileName } = await FileTransferService.decryptAndDownload(token, shareId, objectKey);

                    targetBtn.style.display = 'none';

                    if (message) {
                        msgBox.innerText = message;
                        msgBox.style.display = 'block';
                    }

                    if (fileData && fileData.length > 0) {
                        const blob = new Blob([fileData], { type: "application/octet-stream" });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = fileName || `decrypted_file_${Date.now()}.bin`;
                        document.body.appendChild(a);
                        a.click();
                        document.body.removeChild(a);
                        URL.revokeObjectURL(url);
                        progressMsg.innerText = "✅ 受信と保存が完了しました";
                    } else {
                        progressMsg.innerText = "✅ 受信が完了しました";
                    }
                    progressMsg.style.color = "#2e7d32";
                    // ★追加: 受信完了時にUI上のバッジを「既読」に書き換える
                    const parentDiv = targetBtn.closest('.actions-row').parentElement;
                    const badge = parentDiv.querySelector('.read-badge');
                    if (badge) {
                        badge.style.background = "#e0e0e0";
                        badge.style.color = "#666";
                        badge.innerText = "既読";
                        badge.classList.remove("read-badge");
                    }
                } catch (err) {
                    // ★修正: 404 (削除済み/期限切れ) の場合はシステムエラーとして扱わない
                    if (err.status === 404) {
                        console.info("アイテム取得不可:", err.message); // 赤いエラーログを出さない
                        progressMsg.innerText = "ℹ️ " + err.message;
                        progressMsg.style.color = "#e65100"; // 警告色(オレンジ)
                        targetBtn.style.display = 'none'; // 再試行しても無駄なのでボタン自体を隠す
                    } else {
                        // 本当のシステムエラーやネットワークエラーの場合
                        console.error("復号エラー:", err);
                        progressMsg.innerText = "エラー: " + err.message;
                        progressMsg.style.color = "#da3633"; // エラー色(赤)
                        targetBtn.disabled = false; // 通信エラー等の場合は再試行できるようにボタンを復活
                    }
                }
            };
        });

    } catch (e) {
        console.error("Inboxロードエラー:", e);
        document.getElementById('inbox-list').innerHTML = '<p style="color:red;">受信箱の読み込みに失敗しました。</p>';
    }
}

document.addEventListener('click', async (e) => {
    if (e.target.id === 'send-invite-btn') {
        const email = UI.inviteEmail.value;
        if (!email) return alert("招待する人のメールアドレスを入力してください。");

        const senderHash = await KeyStore.getKeyPair('publichat_coupon_hash');
        const hostEmail = await KeyStore.getKeyPair('publichat_host_email');
        if (email === hostEmail) {
            alert("自分自身のメールアドレスを招待することはできません。");
            return;
        }

        const inviteToken = crypto.randomUUID().replace(/-/g, '');
        let hostPublicKeyB64 = "";
        if (hostEmail) {
            const serializedKey = await KeyStore.getKeyPair(hostEmail);
            if (serializedKey) {
                const myKeyPair = await CryptoKX.deserializeKeyPair(serializedKey);
                const pubKeyRaw = await CryptoKX.exportPubRaw(myKeyPair);
                hostPublicKeyB64 = Utils.b64urlEncode(pubKeyRaw);
            }
        }

        try {
            const res = await fetch(`${API_BASE_URL}/invite`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${senderHash}`
                },
                body: JSON.stringify({ inviteToken, email, senderHash, hostPublicKey: hostPublicKeyB64 })
            });
            
            // ★修正: サーバーから返されたエラーメッセージを取り出して表示するように変更
            if (!res.ok) {
                let errorMsg = "招待情報の登録に失敗しました。";
                try {
                    const errData = await res.json();
                    if (errData.error) errorMsg = errData.error;
                } catch (e) {}
                throw new Error(errorMsg);
            }

            const data = await res.json();
            const finalInviteToken = data.inviteToken || inviteToken;

            const baseUrl = window.location.origin + window.location.pathname;
            const inviteUrl = `${baseUrl}?invite=${finalInviteToken}`;

            await navigator.clipboard.writeText(inviteUrl);

            if (data.status === "already_registered") {
                alert(`✅ ${email} は既に登録済みです。\nアクセス用のリンクをメールで再送し、クリップボードにもコピーしました！`);
            } else if (data.status === "already_invited") {
                alert(`✅ ${email} は招待済み（未登録）です。\n招待メールを再送し、リンクをクリップボードにもコピーしました！`);
            } else {
                alert(`✅ ${email} 宛に新規招待メールを送信し、リンクをコピーしました！`);
            }
            UI.inviteEmail.value = '';
        } catch (err) {
            alert("エラー: " + err.message);
            // ★修正: 上限エラーなどの意図的なサーバーエラーの場合は、不要なURLコピープロンプトを出さないようにする
            if (!err.message.includes("上限")) {
                const baseUrl = window.location.origin + window.location.pathname;
                const inviteUrl = `${baseUrl}?invite=${inviteToken}`;
                prompt("以下のURLをコピーしてください:", inviteUrl);
            }
        }
    }
});

document.addEventListener('DOMContentLoaded', () => {
    const dropZone = document.getElementById('file-drop-zone');
    const fileInput = document.getElementById('file-input');

    if (dropZone && fileInput) {
        dropZone.addEventListener('click', () => fileInput.click());

        dropZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            dropZone.style.background = '#c5cae9';
        });

        dropZone.addEventListener('dragleave', (e) => {
            e.preventDefault();
            dropZone.style.background = '#e8eaf6';
        });

        dropZone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropZone.style.background = '#e8eaf6';
            if (e.dataTransfer.files.length > 0) {
                fileInput.files = e.dataTransfer.files;
                updateDropZoneText();
            }
        });

        fileInput.addEventListener('change', updateDropZoneText);

        function updateDropZoneText() {
            // dropZone の中身を安全にクリア
            while (dropZone.firstChild) {
                dropZone.removeChild(dropZone.firstChild);
            }

            let spanContent;

            if (fileInput.files.length > 0) {
                const names = Array.from(fileInput.files).map(f => f.name).join(', ');
                const displayName = names.length > 50 ? names.substring(0, 50) + '...' : names;

                spanContent = el('span', {},
                    '選択済み: ',
                    el('strong', {}, displayName), // ファイル名は安全なテキストノードとして挿入される
                    el('br'),
                    el('span', { style: 'font-size:0.8em; color:#666;' }, 'クリックで変更')
                );
            } else {
                spanContent = el('span', {},
                    'ファイルをここにドロップ',
                    el('br'),
                    'またはクリックして選択'
                );
            }

            dropZone.appendChild(spanContent);
            dropZone.appendChild(fileInput);
        }

    }
});

document.addEventListener('click', async (e) => {
    const reloadBtn = e.target.closest('#reload-inbox-btn');
    if (reloadBtn) {
        const icon = reloadBtn.querySelector('svg');
        if (icon) {
            icon.style.transition = 'transform 0.5s ease';
            icon.style.transform = 'rotate(360deg)';
        }

        const isHostUser = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
        const token = isHostUser ? await KeyStore.getKeyPair('publichat_coupon_hash') : await KeyStore.getKeyPair('last_invite_token');

        if (token) {
            await loadInbox(token);
        }

        if (icon) {
            setTimeout(() => {
                icon.style.transition = 'none';
                icon.style.transform = 'rotate(0deg)';
            }, 500);
        }
    }
});

document.addEventListener('click', async (e) => {
    // 送信先リストのリロードボタンが押された時の処理
    const reloadRecipientBtn = e.target.closest('#reload-recipient-btn');
    if (reloadRecipientBtn) {
        const icon = reloadRecipientBtn.querySelector('svg');
        if (icon) {
            // アイコンを回転させるアニメーション
            icon.style.transition = 'transform 0.5s ease';
            icon.style.transform = 'rotate(360deg)';
        }

        // 現在のモード（ホストかゲストか）を判定して送信先を再読み込み
        const isHostUser = await KeyStore.getKeyPair('publichat_coupon_hash') ? true : false;
        await loadRecipients(isHostUser);

        if (icon) {
            setTimeout(() => {
                icon.style.transition = 'none';
                icon.style.transform = 'rotate(0deg)';
            }, 500);
        }
    }
});


document.addEventListener('DOMContentLoaded', init);