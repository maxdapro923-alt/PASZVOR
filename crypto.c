#include "crypto.h"
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static void get_local_path(const char *filename, char out_path[MAX_PATH]) {
    DWORD len = GetModuleFileNameA(NULL, out_path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        char *slash = strrchr(out_path, '\\');
        if (slash) {
            *(slash + 1) = '\0';
            strncat(out_path, filename, MAX_PATH - strlen(out_path) - 1);
            return;
        }
    }
    strncpy(out_path, filename, MAX_PATH - 1);
    out_path[MAX_PATH - 1] = '\0';
}

static bool atomic_write_file(const char *target_name, const BYTE *data, size_t len) {
    char final_path[MAX_PATH], tmp_path[MAX_PATH];
    get_local_path(target_name, final_path);
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", final_path);

    FILE *f = fopen(tmp_path, "wb");
    if (!f) return false;
    size_t written = fwrite(data, 1, len, f);
    fflush(f);
    fclose(f);

    if (written != len) {
        DeleteFileA(tmp_path);
        return false;
    }
    if (!MoveFileExA(tmp_path, final_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileA(tmp_path);
        return false;
    }
    return true;
}

static bool gen_random_bytes(BYTE *buf, ULONG len) {
    return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

static bool sha256_hash(const BYTE *data, ULONG data_len, BYTE out_hash[HASH_LEN]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;

    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
        if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
            if (BCRYPT_SUCCESS(BCryptHashData(hHash, (PUCHAR)data, data_len, 0)) &&
                BCRYPT_SUCCESS(BCryptFinishHash(hHash, out_hash, HASH_LEN, 0))) {
                ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static bool derive_key(const char *passkey, const BYTE salt[SALT_LEN], BYTE out_key[HASH_LEN]) {
    size_t pass_len = strlen(passkey);
    ULONG total_len = (ULONG)(SALT_LEN + pass_len);
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, total_len);
    if (!buf) return false;

    memcpy(buf, salt, SALT_LEN);
    memcpy(buf + SALT_LEN, passkey, pass_len);

    BYTE current[HASH_LEN];
    bool ok = sha256_hash(buf, total_len, current);
    SecureZeroMemory(buf, total_len);
    HeapFree(GetProcessHeap(), 0, buf);

    for (int i = 0; ok && i < 10000; i++) {
        ok = sha256_hash(current, HASH_LEN, current);
    }
    if (ok) memcpy(out_key, current, HASH_LEN);
    SecureZeroMemory(current, HASH_LEN);
    return ok;
}

bool crypto_generate_password(char *out_buf, int length, bool use_upper, bool use_lower, bool use_digits, bool use_symbols) {
    if (!out_buf || length < 8 || length > 64) return false;

    const char *UPPER   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *LOWER   = "abcdefghijklmnopqrstuvwxyz";
    const char *DIGITS  = "0123456789";
    const char *SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";

    char charset[128] = {0};
    if (use_upper)   strcat(charset, UPPER);
    if (use_lower)   strcat(charset, LOWER);
    if (use_digits)  strcat(charset, DIGITS);
    if (use_symbols) strcat(charset, SYMBOLS);

    size_t pool_len = strlen(charset);
    if (pool_len == 0) return false;

    BYTE rnd;
    size_t limit = 256 - (256 % pool_len);

    for (int i = 0; i < length; i++) {
        do {
            if (!gen_random_bytes(&rnd, 1)) return false;
        } while (rnd >= limit);
        out_buf[i] = charset[rnd % pool_len];
    }
    out_buf[length] = '\0';
    return true;
}

int crypto_evaluate_strength(const char *password) {
    if (!password) return 0;
    size_t len = strlen(password);
    if (len < 8) return 0;

    bool has_u = false, has_l = false, has_d = false, has_s = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)password[i];
        if (isupper(c)) has_u = true;
        else if (islower(c)) has_l = true;
        else if (isdigit(c)) has_d = true;
        else has_s = true;
    }

    int types = (int)has_u + (int)has_l + (int)has_d + (int)has_s;
    int score = 0;
    if (len >= 8)  score++;
    if (len >= 12) score++;
    if (len >= 16) score++;
    if (types >= 3) score++;
    if (types == 4) score++;

    if (score <= 1) return 0;
    if (score == 2) return 1;
    if (score <= 4) return 2;
    return 3;
}

bool crypto_master_exists(void) {
    char path[MAX_PATH];
    get_local_path("master.key", path);
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
}

bool crypto_save_master(const char *passkey) {
    if (!passkey || strlen(passkey) < 4) return false;

    BYTE blob[SALT_LEN + HASH_LEN];
    if (!gen_random_bytes(blob, SALT_LEN)) return false;
    if (!derive_key(passkey, blob, blob + SALT_LEN)) return false;

    bool ok = atomic_write_file("master.key", blob, sizeof(blob));
    SecureZeroMemory(blob, sizeof(blob));
    return ok;
}

bool crypto_verify_master(const char *passkey) {
    if (!passkey) return false;

    char path[MAX_PATH];
    get_local_path("master.key", path);
    FILE *f = fopen(path, "rb");
    if (!f) return false;

    BYTE salt[SALT_LEN], stored_key[HASH_LEN];
    size_t r1 = fread(salt, 1, SALT_LEN, f);
    size_t r2 = fread(stored_key, 1, HASH_LEN, f);
    fclose(f);

    if (r1 != SALT_LEN || r2 != HASH_LEN) return false;

    BYTE test_key[HASH_LEN];
    if (!derive_key(passkey, salt, test_key)) return false;

    BYTE diff = 0;
    for (int i = 0; i < HASH_LEN; i++) {
        diff |= (stored_key[i] ^ test_key[i]);
    }
    SecureZeroMemory(test_key, HASH_LEN);
    return (diff == 0);
}

bool crypto_save_vault(const char *passkey, const VaultEntry *entries, int count) {
    if (!passkey || count < 0 || count > MAX_ENTRIES) return false;

    BYTE salt[SALT_LEN], iv[IV_LEN], key[HASH_LEN];
    if (!gen_random_bytes(salt, SALT_LEN) || !gen_random_bytes(iv, IV_LEN)) return false;
    if (!derive_key(passkey, salt, key)) return false;

    DWORD plain_len = (DWORD)(sizeof(int) + (size_t)count * sizeof(VaultEntry));
    BYTE *plain_buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, plain_len);
    if (!plain_buf) {
        SecureZeroMemory(key, HASH_LEN);
        return false;
    }
    memcpy(plain_buf, &count, sizeof(int));
    if (count > 0 && entries) {
        memcpy(plain_buf + sizeof(int), entries, (size_t)count * sizeof(VaultEntry));
    }

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;

    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) {
        BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key, HASH_LEN, 0))) {
            BYTE iv_copy[IV_LEN];
            memcpy(iv_copy, iv, IV_LEN);

            DWORD cipher_len = 0;
            BCryptEncrypt(hKey, plain_buf, plain_len, NULL, iv_copy, IV_LEN, NULL, 0, &cipher_len, BCRYPT_BLOCK_PADDING);

            DWORD total_out = SALT_LEN + IV_LEN + cipher_len;
            BYTE *out_blob = (BYTE *)HeapAlloc(GetProcessHeap(), 0, total_out);
            if (out_blob) {
                memcpy(out_blob, salt, SALT_LEN);
                memcpy(out_blob + SALT_LEN, iv, IV_LEN);
                memcpy(iv_copy, iv, IV_LEN);
                if (BCRYPT_SUCCESS(BCryptEncrypt(hKey, plain_buf, plain_len, NULL, iv_copy, IV_LEN,
                                                 out_blob + SALT_LEN + IV_LEN, cipher_len, &cipher_len, BCRYPT_BLOCK_PADDING))) {
                    ok = atomic_write_file("vault.dat", out_blob, SALT_LEN + IV_LEN + cipher_len);
                }
                HeapFree(GetProcessHeap(), 0, out_blob);
            }
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    SecureZeroMemory(plain_buf, plain_len);
    HeapFree(GetProcessHeap(), 0, plain_buf);
    SecureZeroMemory(key, HASH_LEN);
    return ok;
}

int crypto_load_vault(const char *passkey, VaultEntry *entries, int max_entries) {
    if (!passkey || !entries) return 0;

    char path[MAX_PATH];
    get_local_path("vault.dat", path);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;

    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (file_size <= (SALT_LEN + IV_LEN)) {
        fclose(f);
        return 0;
    }

    BYTE salt[SALT_LEN], iv[IV_LEN];
    fread(salt, 1, SALT_LEN, f);
    fread(iv, 1, IV_LEN, f);

    DWORD cipher_len = (DWORD)(file_size - SALT_LEN - IV_LEN);
    BYTE *cipher_buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, cipher_len);
    if (!cipher_buf) {
        fclose(f);
        return -1;
    }
    fread(cipher_buf, 1, cipher_len, f);
    fclose(f);

    BYTE key[HASH_LEN];
    if (!derive_key(passkey, salt, key)) {
        HeapFree(GetProcessHeap(), 0, cipher_buf);
        return -1;
    }

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    int loaded_count = -1;

    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) {
        BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key, HASH_LEN, 0))) {
            BYTE iv_copy[IV_LEN];
            memcpy(iv_copy, iv, IV_LEN);

            DWORD plain_len = 0;
            if (BCRYPT_SUCCESS(BCryptDecrypt(hKey, cipher_buf, cipher_len, NULL, iv_copy, IV_LEN, NULL, 0, &plain_len, BCRYPT_BLOCK_PADDING))) {
                BYTE *plain_buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, plain_len);
                if (plain_buf) {
                    memcpy(iv_copy, iv, IV_LEN);
                    if (BCRYPT_SUCCESS(BCryptDecrypt(hKey, cipher_buf, cipher_len, NULL, iv_copy, IV_LEN, plain_buf, plain_len, &plain_len, BCRYPT_BLOCK_PADDING))) {
                        if (plain_len >= sizeof(int)) {
                            int count = 0;
                            memcpy(&count, plain_buf, sizeof(int));
                            if (count >= 0 && count <= max_entries && plain_len >= sizeof(int) + (size_t)count * sizeof(VaultEntry)) {
                                if (count > 0) {
                                    memcpy(entries, plain_buf + sizeof(int), (size_t)count * sizeof(VaultEntry));
                                }
                                loaded_count = count;
                            }
                        }
                    }
                    SecureZeroMemory(plain_buf, plain_len);
                    HeapFree(GetProcessHeap(), 0, plain_buf);
                }
            }
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    HeapFree(GetProcessHeap(), 0, cipher_buf);
    SecureZeroMemory(key, HASH_LEN);
    return loaded_count;
}
