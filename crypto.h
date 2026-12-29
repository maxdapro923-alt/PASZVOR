#ifndef CRYPTO_H
#define CRYPTO_H

#include <windows.h>
#include <stdbool.h>

#define MAX_ENTRIES      128
#define MAX_LABEL_LEN    64
#define MAX_PASS_LEN     65
#define SALT_LEN         16
#define HASH_LEN         32
#define IV_LEN           16

typedef struct {
    char label[MAX_LABEL_LEN];
    char password[MAX_PASS_LEN];
} VaultEntry;

// Cryptographically secure random password generator
bool crypto_generate_password(char *out_buf, int length, bool use_upper, bool use_lower, bool use_digits, bool use_symbols);

// Password strength evaluator (0 = Weak, 1 = Moderate, 2 = Strong, 3 = Very Strong)
int crypto_evaluate_strength(const char *password);

// Master passkey setup & verification (uses master.key)
bool crypto_master_exists(void);
bool crypto_save_master(const char *passkey);
bool crypto_verify_master(const char *passkey);

// Encrypted vault storage (uses vault.dat)
bool crypto_save_vault(const char *passkey, const VaultEntry *entries, int count);
int  crypto_load_vault(const char *passkey, VaultEntry *entries, int max_entries);

#endif // CRYPTO_H
