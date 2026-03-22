// ============================================================
// libs/config.js
// ============================================================

export const Config = {
    // API・DB設定（既出）
    API_BASE_URL: "(default)",
    DB_NAME: "(default)",
    STORE_NAME: "KeyPairs",
    DB_VERSION: 1,

    // アルゴリズム識別子
    ENTRY_TYPE_HYBRID_PQC: 3,
    HYBRID_ALGO: "X25519+ML-KEM-768",
    FILE_V2_MAGIC: new Uint8Array([0x50, 0x43, 0x32, 0x00]),

    // セキュリティ・パラメータ ★追加
    PBKDF_ITER: 100000,
    PBKDF_BITS: 512,
    SALT_STRING: "(default)",

    // 暗号スイート設定
    ALGO_AES: "AES-GCM",
    ALGO_HASH_512: "SHA-512",

    // コンテキスト識別子 (KDF用)
    INFO_CHAT: "publichat-chat-key-v1",
    INFO_FILE: "publichat-file-key-v1",
    INFO_AUTH: "publichat-auth-v1"
};