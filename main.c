#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "raes_lib.h"

int main() {
    printf("=== RAES-256 Final Patched Test (C) ===\n");

    const char *msg = "Salam! Bu son versiya tam auditden kecmisdir.";
    size_t msg_len = strlen(msg);

    uint8_t key[RAES_KEY_SIZE];
    uint8_t iv[RAES_IV_SIZE];
    uint8_t *ct = malloc(msg_len);
    uint8_t tag[RAES_TAG_SIZE];
    uint8_t *pt = malloc(msg_len);

    // Generate Key with current time as seed (for demo)
    raes_generate_key((uint64_t)time(NULL), key);
    printf("[+] Açar yaradıldı (HKDF + Riemann).\n");

    // Encrypt
    int ct_len = raes_encrypt((uint8_t*)msg, msg_len, key, iv, ct, tag);
    if (ct_len < 0) { printf("Şifrələmə xətası!\n"); return 1; }
    printf("[+] Şifrələndi (%d bayt).\n", ct_len);

    // Decrypt
    int pt_len = raes_decrypt(ct, ct_len, key, iv, tag, pt);
    if (pt_len < 0) {
        printf("[-] XƏTA: Doğrulama uğursuzdur!\n");
    } else {
        pt[pt_len] = '\0';
        printf("[+] Açıldı: %s\n", pt);
        if (strcmp(msg, (char*)pt) == 0) {
            printf("\n✅ UĞURLU: Sistem tam işləkdir.\n");
        }
    }

    free(ct);
    free(pt);
    return 0;
}
