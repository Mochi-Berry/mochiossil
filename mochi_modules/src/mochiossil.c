/*
 * mochiossil.c — OpenSSL EVP-backed crypto module (port of mochicrypto's
 * bcrypt implementation to OpenSSL, cross-platform).
 *
 * Same export surface as mochicrypto so it can drop in as the crypto backend:
 *   randomHex(md5Hex|sha1Hex|sha256Hex|sha384Hex|sha512Hex)
 *   hmacSha1Hex|hmacSha256Hex|hmacSha512Hex
 *   pbkdf2Hex, aesGcmEncryptHex, aesGcmDecryptHex,
 *   aesCtrCryptHex, aesCbcEncryptHex, aesCbcDecryptHex, timingSafeEqual
 *
 * Backed by OpenSSL EVP (EVP_Digest / HMAC / EVP_CIPHER_CTX / RAND_bytes /
 * PKCS5_PBKDF2_HMAC / CRYPTO_memcmp). Link against libcrypto (libcrypto.so on
 * POSIX, libcrypto-3-x64.dll on Windows). No engine symbols are imported at
 * link time; the engine entry points resolve via mbjs_runtime.h at init.
 */
#include "mbjs_runtime.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/pkcs12.h>
#include <openssl/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static MBJSRuntime rt;

static char *js_cstr_len(MBJSContext *ctx, MBJSValueConst v, size_t *out_len)
{
    size_t len = 0;
    const char *p = rt.ToCStringLen(ctx, &len, v);
    char *out;
    if (!p) return NULL;
    out = (char *)malloc(len + 1);
    if (!out) {
        rt.FreeCString(ctx, p);
        return NULL;
    }
    memcpy(out, p, len);
    out[len] = 0;
    rt.FreeCString(ctx, p);
    if (out_len) *out_len = len;
    return out;
}

static MBJSValue js_str(MBJSContext *ctx, const char *s, size_t len)
{
    if (!s) return rt.NewStringLen(ctx, "", 0);
    return rt.NewStringLen(ctx, s, len);
}

static MBJSValue js_error(MBJSContext *ctx, const char *what)
{
    rt.ThrowTypeError(ctx, "mochiossil: %s", what);
    return MBJS_EXCEPTION; /* a C func that threw MUST return MBJS_EXCEPTION */
}

static double js_number(MBJSContext *ctx, MBJSValueConst v)
{
    double d = 0;
    if (rt.ToFloat64(ctx, &d, v) != 0) return 0;
    return d;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *hex_bytes(MBJSContext *ctx, MBJSValueConst value, size_t *out_len)
{
    char *text = js_cstr_len(ctx, value, NULL);
    size_t len;
    size_t i;
    unsigned char *out;
    if (!text) return NULL;
    len = strlen(text);
    if (len % 2 != 0) {
        free(text);
        js_error(ctx, "hex input must have even length");
        return NULL;
    }
    out = (unsigned char *)malloc(len / 2 + 1);
    if (!out) {
        free(text);
        js_error(ctx, "out of memory");
        return NULL;
    }
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(text[i * 2]);
        int lo = hexval(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(text);
            free(out);
            js_error(ctx, "invalid hex input");
            return NULL;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    free(text);
    out[len / 2] = 0;
    if (out_len) *out_len = len / 2;
    return out;
}

static char *bytes_hex(const unsigned char *data, size_t len)
{
    static const char table[] = "0123456789abcdef";
    char *out = (char *)malloc(len * 2 + 1);
    size_t i;
    if (!out) return NULL;
    for (i = 0; i < len; i++) {
        out[i * 2] = table[data[i] >> 4];
        out[i * 2 + 1] = table[data[i] & 15];
    }
    out[len * 2] = 0;
    return out;
}

static void append(char **buf, size_t *cap, size_t *len, const char *s, size_t n)
{
    size_t need = *len + n + 1;
    if (need > *cap) {
        size_t next = *cap ? *cap : 256;
        char *tmp;
        while (next < need) next *= 2;
        tmp = (char *)realloc(*buf, next);
        if (!tmp) return;
        *buf = tmp;
        *cap = next;
    }
    memcpy(*buf + *len, s, n);
    *len += n;
    (*buf)[*len] = 0;
}

static MBJSValue hex_result(MBJSContext *ctx, const unsigned char *data, size_t len)
{
    char *hex = bytes_hex(data, len);
    MBJSValue out;
    if (!hex) return js_error(ctx, "out of memory");
    out = js_str(ctx, hex, strlen(hex));
    free(hex);
    return out;
}

/* ---- one-shot digest (EVP_Digest) ---- */
static MBJSValue hash_hex(MBJSContext *ctx, const EVP_MD *(*md)(void), MBJSValueConst value)
{
    size_t data_len = 0;
    unsigned char *data = hex_bytes(ctx, value, &data_len);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    MBJSValue out;
    if (!data) return MBJS_EXCEPTION;
    if (EVP_Digest(data, data_len, digest, &digest_len, md(), NULL) != 1) {
        free(data);
        return js_error(ctx, "digest failed");
    }
    out = hex_result(ctx, digest, digest_len);
    free(data);
    return out;
}

static MBJSValue hmac_hex(MBJSContext *ctx, const EVP_MD *(*md)(void),
                          MBJSValueConst keyValue, MBJSValueConst dataValue)
{
    size_t key_len = 0;
    size_t data_len = 0;
    unsigned char *key = hex_bytes(ctx, keyValue, &key_len);
    unsigned char *data = hex_bytes(ctx, dataValue, &data_len);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    MBJSValue out;
    if (!key || !data) {
        free(key);
        free(data);
        return MBJS_EXCEPTION;
    }
    if (HMAC(md(), key, (int)key_len, data, data_len, digest, &digest_len) == NULL) {
        free(key);
        free(data);
        return js_error(ctx, "hmac failed");
    }
    out = hex_result(ctx, digest, digest_len);
    free(key);
    free(data);
    return out;
}

static MBJSValue crypto_random(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{
    size_t len;
    unsigned char *buf;
    MBJSValue out;
    (void)this_val;
    if (argc < 1) return js_error(ctx, "randomHex needs a length");
    len = (size_t)js_number(ctx, argv[0]);
    if (len == 0 || len > 1024 * 1024) return js_error(ctx, "invalid random length");
    buf = (unsigned char *)malloc(len);
    if (!buf) return js_error(ctx, "out of memory");
    if (RAND_bytes(buf, (int)len) != 1) {
        free(buf);
        return js_error(ctx, "random failed");
    }
    out = hex_result(ctx, buf, len);
    free(buf);
    return out;
}

#define HASH_FN(name, md_fn) \
static MBJSValue name(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv) \
{ (void)this_val; if (argc < 1) return js_error(ctx, #name " needs data"); return hash_hex(ctx, md_fn, argv[0]); }

#define HMAC_FN(name, md_fn) \
static MBJSValue name(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv) \
{ (void)this_val; if (argc < 2) return js_error(ctx, #name " needs key and data"); return hmac_hex(ctx, md_fn, argv[0], argv[1]); }

HASH_FN(crypto_md5, EVP_md5)
HASH_FN(crypto_sha1, EVP_sha1)
HASH_FN(crypto_sha256, EVP_sha256)
HASH_FN(crypto_sha384, EVP_sha384)
HASH_FN(crypto_sha512, EVP_sha512)
HMAC_FN(crypto_hmac_sha1, EVP_sha1)
HMAC_FN(crypto_hmac_sha256, EVP_sha256)
HMAC_FN(crypto_hmac_sha512, EVP_sha512)

static MBJSValue crypto_pbkdf2(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{
    size_t pwd_len = 0;
    size_t salt_len = 0;
    char *pwd;
    unsigned char *salt;
    unsigned char *out_buf;
    int iterations;
    int key_len;
    const EVP_MD *md;
    MBJSValue out;
    (void)this_val;
    if (argc < 5) return js_error(ctx, "pbkdf2 needs password, salt, iterations, length, hash");
    pwd = js_cstr_len(ctx, argv[0], &pwd_len);
    salt = hex_bytes(ctx, argv[1], &salt_len);
    if (!pwd || !salt) {
        free(pwd);
        free(salt);
        return MBJS_EXCEPTION;
    }
    iterations = (int)js_number(ctx, argv[2]);
    key_len = (int)js_number(ctx, argv[3]);
    if (iterations <= 0 || key_len <= 0 || key_len > 1024 * 1024) {
        free(pwd);
        free(salt);
        return js_error(ctx, "invalid pbkdf2 parameters");
    }
    {
        int which = (int)js_number(ctx, argv[4]);
        md = EVP_sha256();
        if (which == 1) md = EVP_sha1();
        else if (which == 3) md = EVP_sha384();
        else if (which == 4) md = EVP_sha512();
    }
    out_buf = (unsigned char *)malloc((size_t)key_len);
    if (!out_buf) {
        free(pwd);
        free(salt);
        return js_error(ctx, "out of memory");
    }
    if (PKCS5_PBKDF2_HMAC(pwd, (int)pwd_len, salt, (int)salt_len,
                          iterations, md, key_len, out_buf) != 1) {
        free(pwd);
        free(salt);
        free(out_buf);
        return js_error(ctx, "pbkdf2 failed");
    }
    out = hex_result(ctx, out_buf, (size_t)key_len);
    free(pwd);
    free(salt);
    free(out_buf);
    return out;
}

/* ---- AES ---- */

static const EVP_CIPHER *(*aes_cipher(size_t key_len, const char *mode))(void)
{
    if (key_len == 16) {
        if (strcmp(mode, "gcm") == 0) return EVP_aes_128_gcm;
        if (strcmp(mode, "ctr") == 0) return EVP_aes_128_ctr;
        return EVP_aes_128_cbc;
    }
    if (key_len == 24) {
        if (strcmp(mode, "gcm") == 0) return EVP_aes_192_gcm;
        if (strcmp(mode, "ctr") == 0) return EVP_aes_192_ctr;
        return EVP_aes_192_cbc;
    }
    if (strcmp(mode, "gcm") == 0) return EVP_aes_256_gcm;
    if (strcmp(mode, "ctr") == 0) return EVP_aes_256_ctr;
    return EVP_aes_256_cbc;
}

static MBJSValue aes_gcm_encrypt(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{
    size_t key_len = 0, iv_len = 0, aad_len = 0, data_len = 0;
    unsigned char *key, *iv, *aad, *data;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *out = NULL;
    unsigned char tag[16];
    int done = 0, final_len = 0;
    char *data_hex = NULL, *tag_hex = NULL, *json = NULL;
    size_t cap = 0, len = 0;
    MBJSValue result;
    (void)this_val;
    if (argc < 4) return js_error(ctx, "aesGcmEncrypt needs key, iv, aad, data");
    key = hex_bytes(ctx, argv[0], &key_len);
    iv = hex_bytes(ctx, argv[1], &iv_len);
    aad = hex_bytes(ctx, argv[2], &aad_len);
    data = hex_bytes(ctx, argv[3], &data_len);
    if (!key || !iv || !aad || !data) goto fail;
    cctx = EVP_CIPHER_CTX_new();
    if (!cctx) goto fail;
    if (EVP_EncryptInit_ex(cctx, aes_cipher(key_len, "gcm")(), NULL, NULL, NULL) != 1) goto fail;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) != 1) goto fail;
    if (EVP_EncryptInit_ex(cctx, NULL, NULL, key, iv) != 1) goto fail;
    if (aad_len && EVP_EncryptUpdate(cctx, NULL, &done, aad, (int)aad_len) != 1) goto fail;
    out = (unsigned char *)malloc(data_len + EVP_MAX_BLOCK_LENGTH);
    if (!out) goto fail;
    if (EVP_EncryptUpdate(cctx, out, &done, data, (int)data_len) != 1) goto fail;
    if (EVP_EncryptFinal_ex(cctx, out + done, &final_len) != 1) goto fail;
    done += final_len;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) goto fail;
    data_hex = bytes_hex(out, (size_t)done);
    tag_hex = bytes_hex(tag, sizeof(tag));
    if (!data_hex || !tag_hex) goto fail;
    append(&json, &cap, &len, "{\"data\":\"", 9);
    append(&json, &cap, &len, data_hex, strlen(data_hex));
    append(&json, &cap, &len, "\",\"tag\":\"", 9);
    append(&json, &cap, &len, tag_hex, strlen(tag_hex));
    append(&json, &cap, &len, "\"}", 2);
    result = js_str(ctx, json ? json : "{}", len);
    EVP_CIPHER_CTX_free(cctx);
    free(json); free(data_hex); free(tag_hex); free(out);
    free(key); free(iv); free(aad); free(data);
    return result;
fail:
    EVP_CIPHER_CTX_free(cctx);
    free(json); free(data_hex); free(tag_hex); free(out);
    free(key); free(iv); free(aad); free(data);
    return js_error(ctx, "aes-gcm encrypt failed");
}

static MBJSValue aes_gcm_decrypt(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{
    size_t key_len = 0, iv_len = 0, aad_len = 0, data_len = 0, tag_len = 0;
    unsigned char *key, *iv, *aad, *data, *tag;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *out = NULL;
    int done = 0, final_len = 0;
    MBJSValue result;
    (void)this_val;
    if (argc < 5) return js_error(ctx, "aesGcmDecrypt needs key, iv, aad, data, tag");
    key = hex_bytes(ctx, argv[0], &key_len);
    iv = hex_bytes(ctx, argv[1], &iv_len);
    aad = hex_bytes(ctx, argv[2], &aad_len);
    data = hex_bytes(ctx, argv[3], &data_len);
    tag = hex_bytes(ctx, argv[4], &tag_len);
    if (!key || !iv || !aad || !data || !tag) goto fail;
    cctx = EVP_CIPHER_CTX_new();
    if (!cctx) goto fail;
    if (EVP_DecryptInit_ex(cctx, aes_cipher(key_len, "gcm")(), NULL, NULL, NULL) != 1) goto fail;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) != 1) goto fail;
    if (EVP_DecryptInit_ex(cctx, NULL, NULL, key, iv) != 1) goto fail;
    if (aad_len && EVP_DecryptUpdate(cctx, NULL, &done, aad, (int)aad_len) != 1) goto fail;
    out = (unsigned char *)malloc(data_len + EVP_MAX_BLOCK_LENGTH);
    if (!out) goto fail;
    if (EVP_DecryptUpdate(cctx, out, &done, data, (int)data_len) != 1) goto fail;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, (int)tag_len, tag) != 1) goto fail;
    if (EVP_DecryptFinal_ex(cctx, out + done, &final_len) != 1) {
        /* auth failure: tag mismatch. Match mochicrypto: return "" */
        result = js_str(ctx, "", 0);
        EVP_CIPHER_CTX_free(cctx);
        free(out);
        free(key); free(iv); free(aad); free(data); free(tag);
        return result;
    }
    done += final_len;
    result = hex_result(ctx, out, (size_t)done);
    EVP_CIPHER_CTX_free(cctx);
    free(out);
    free(key); free(iv); free(aad); free(data); free(tag);
    return result;
fail:
    EVP_CIPHER_CTX_free(cctx);
    free(out);
    free(key); free(iv); free(aad); free(data); free(tag);
    return js_error(ctx, "aes-gcm decrypt failed");
}

static MBJSValue aes_cbc_crypt(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv, int decrypt)
{
    size_t key_len = 0, iv_len = 0, data_len = 0;
    unsigned char *key, *iv, *data;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *out = NULL;
    int done = 0, final_len = 0;
    MBJSValue result;
    (void)this_val;
    if (argc < 3) return js_error(ctx, "aesCrypt needs key, iv, data");
    key = hex_bytes(ctx, argv[0], &key_len);
    iv = hex_bytes(ctx, argv[1], &iv_len);
    data = hex_bytes(ctx, argv[2], &data_len);
    if (!key || !iv || !data) goto fail;
    if (iv_len < 16) goto fail;
    out = (unsigned char *)malloc(data_len + EVP_MAX_BLOCK_LENGTH);
    if (!out) goto fail;
    cctx = EVP_CIPHER_CTX_new();
    if (!cctx) goto fail;
    if (decrypt) {
        if (EVP_DecryptInit_ex(cctx, aes_cipher(key_len, "cbc")(), NULL, key, iv) != 1) goto fail;
        if (EVP_DecryptUpdate(cctx, out, &done, data, (int)data_len) != 1) goto fail;
        if (EVP_DecryptFinal_ex(cctx, out + done, &final_len) != 1) goto fail;
    } else {
        if (EVP_EncryptInit_ex(cctx, aes_cipher(key_len, "cbc")(), NULL, key, iv) != 1) goto fail;
        if (EVP_EncryptUpdate(cctx, out, &done, data, (int)data_len) != 1) goto fail;
        if (EVP_EncryptFinal_ex(cctx, out + done, &final_len) != 1) goto fail;
    }
    done += final_len;
    result = hex_result(ctx, out, (size_t)done);
    EVP_CIPHER_CTX_free(cctx);
    free(out);
    free(key); free(iv); free(data);
    return result;
fail:
    EVP_CIPHER_CTX_free(cctx);
    free(out);
    free(key); free(iv); free(data);
    return js_error(ctx, "aes-cbc failed");
}

static MBJSValue crypto_aes_ctr_crypt(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{
    size_t key_len = 0, iv_len = 0, data_len = 0;
    unsigned char *key, *iv, *data;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char *out = NULL;
    int done = 0, final_len = 0;
    MBJSValue result;
    (void)this_val;
    if (argc < 3) return js_error(ctx, "aesCtrCrypt needs key, iv, data");
    key = hex_bytes(ctx, argv[0], &key_len);
    iv = hex_bytes(ctx, argv[1], &iv_len);
    data = hex_bytes(ctx, argv[2], &data_len);
    if (!key || !iv || !data) goto fail;
    if (iv_len < 16) goto fail;
    out = (unsigned char *)malloc(data_len + EVP_MAX_BLOCK_LENGTH);
    if (!out) goto fail;
    cctx = EVP_CIPHER_CTX_new();
    if (!cctx) goto fail;
    if (EVP_EncryptInit_ex(cctx, aes_cipher(key_len, "ctr")(), NULL, key, iv) != 1) goto fail;
    if (EVP_EncryptUpdate(cctx, out, &done, data, (int)data_len) != 1) goto fail;
    if (EVP_EncryptFinal_ex(cctx, out + done, &final_len) != 1) goto fail;
    done += final_len;
    result = hex_result(ctx, out, (size_t)done);
    EVP_CIPHER_CTX_free(cctx);
    free(out);
    free(key); free(iv); free(data);
    return result;
fail:
    EVP_CIPHER_CTX_free(cctx);
    free(out);
    free(key); free(iv); free(data);
    return js_error(ctx, "aes-ctr failed");
}

static MBJSValue crypto_aes_cbc_encrypt(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{ return aes_cbc_crypt(ctx, this_val, argc, argv, 0); }

static MBJSValue crypto_aes_cbc_decrypt(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{ return aes_cbc_crypt(ctx, this_val, argc, argv, 1); }

static MBJSValue crypto_timing_safe_equal(MBJSContext *ctx, MBJSValueConst this_val, int argc, MBJSValueConst *argv)
{
    size_t a_len = 0, b_len = 0;
    unsigned char *a, *b;
    int equal;
    (void)this_val;
    if (argc < 2) return js_error(ctx, "timingSafeEqual needs two values");
    a = hex_bytes(ctx, argv[0], &a_len);
    b = hex_bytes(ctx, argv[1], &b_len);
    if (!a || !b) { free(a); free(b); return MBJS_EXCEPTION; }
    if (a_len != b_len) {
        equal = 0;
    } else {
        equal = (CRYPTO_memcmp(a, b, a_len) == 0);
    }
    free(a);
    free(b);
    return MBJS_NewInt32(ctx, equal);
}

static int crypto_mod_init(MBJSContext *ctx, MBJSModuleDef *m)
{
    const MBJSCFunctionListEntry tab[] = {
        MBJS_CFUNC_DEF("randomHex", 1, crypto_random),
        MBJS_CFUNC_DEF("md5Hex", 1, crypto_md5),
        MBJS_CFUNC_DEF("sha1Hex", 1, crypto_sha1),
        MBJS_CFUNC_DEF("sha256Hex", 1, crypto_sha256),
        MBJS_CFUNC_DEF("sha384Hex", 1, crypto_sha384),
        MBJS_CFUNC_DEF("sha512Hex", 1, crypto_sha512),
        MBJS_CFUNC_DEF("hmacSha1Hex", 2, crypto_hmac_sha1),
        MBJS_CFUNC_DEF("hmacSha256Hex", 2, crypto_hmac_sha256),
        MBJS_CFUNC_DEF("hmacSha512Hex", 2, crypto_hmac_sha512),
        MBJS_CFUNC_DEF("pbkdf2Hex", 5, crypto_pbkdf2),
        MBJS_CFUNC_DEF("aesGcmEncryptHex", 4, aes_gcm_encrypt),
        MBJS_CFUNC_DEF("aesGcmDecryptHex", 5, aes_gcm_decrypt),
        MBJS_CFUNC_DEF("aesCtrCryptHex", 3, crypto_aes_ctr_crypt),
        MBJS_CFUNC_DEF("aesCbcEncryptHex", 3, crypto_aes_cbc_encrypt),
        MBJS_CFUNC_DEF("aesCbcDecryptHex", 3, crypto_aes_cbc_decrypt),
        MBJS_CFUNC_DEF("timingSafeEqual", 2, crypto_timing_safe_equal),
    };
    return rt.SetModuleExportList(ctx, m, tab, (int)(sizeof(tab) / sizeof(tab[0])));
}

MBJS_MODULE_EXTERN MBJSModuleDef *mbjs_init_module(MBJSContext *ctx, const char *name)
{
    const MBJSCFunctionListEntry tab[] = {
        MBJS_CFUNC_DEF("randomHex", 1, crypto_random),
        MBJS_CFUNC_DEF("md5Hex", 1, crypto_md5),
        MBJS_CFUNC_DEF("sha1Hex", 1, crypto_sha1),
        MBJS_CFUNC_DEF("sha256Hex", 1, crypto_sha256),
        MBJS_CFUNC_DEF("sha384Hex", 1, crypto_sha384),
        MBJS_CFUNC_DEF("sha512Hex", 1, crypto_sha512),
        MBJS_CFUNC_DEF("hmacSha1Hex", 2, crypto_hmac_sha1),
        MBJS_CFUNC_DEF("hmacSha256Hex", 2, crypto_hmac_sha256),
        MBJS_CFUNC_DEF("hmacSha512Hex", 2, crypto_hmac_sha512),
        MBJS_CFUNC_DEF("pbkdf2Hex", 5, crypto_pbkdf2),
        MBJS_CFUNC_DEF("aesGcmEncryptHex", 4, aes_gcm_encrypt),
        MBJS_CFUNC_DEF("aesGcmDecryptHex", 5, aes_gcm_decrypt),
        MBJS_CFUNC_DEF("aesCtrCryptHex", 3, crypto_aes_ctr_crypt),
        MBJS_CFUNC_DEF("aesCbcEncryptHex", 3, crypto_aes_cbc_encrypt),
        MBJS_CFUNC_DEF("aesCbcDecryptHex", 3, crypto_aes_cbc_decrypt),
        MBJS_CFUNC_DEF("timingSafeEqual", 2, crypto_timing_safe_equal),
    };
    const char *missing = mbjs_runtime_resolve(&rt);
    MBJSModuleDef *m;
    if (missing) return NULL;
    m = rt.NewCModule(ctx, name ? name : "mochiossil", crypto_mod_init);
    if (!m) return NULL;
    if (rt.AddModuleExportList(ctx, m, tab, (int)(sizeof(tab) / sizeof(tab[0]))) != 0) return NULL;
    return m;
}
