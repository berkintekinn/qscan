#include <openssl/evp.h>
#include <openssl/rsa.h>

int make(void) {
    RSA *r = RSA_new();
    RSA_generate_key_ex(r, 2048, NULL, NULL);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    return 0;
}
