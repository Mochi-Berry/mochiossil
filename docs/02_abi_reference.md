# 02 — ABI Reference (mochiossil)

- Native entry point: `mbjs_init_module()`
- ABI version: `MBC1`
- Header ABI:
- `include/mochiossil.h`
- `include/mochiossil_abi.h`

## Runtime exports (16 — from manifest.json)

- `aesCbcDecryptHex`
- `aesCbcEncryptHex`
- `aesCtrCryptHex`
- `aesGcmDecryptHex`
- `aesGcmEncryptHex`
- `hmacSha1Hex`
- `hmacSha256Hex`
- `hmacSha512Hex`
- `md5Hex`
- `pbkdf2Hex`
- `randomHex`
- `sha1Hex`
- `sha256Hex`
- `sha384Hex`
- `sha512Hex`
- `timingSafeEqual`

Symbols above are exposed by `mochi_modules/src/mochiossil.c` through
`MBJS_AddModuleExportList()` inside `mbjs_init_module()`; the values are
recorded by `MBJS_SetModuleExportList()` in the module init func.

## Build variables (no absolute host paths)

- `ENGINE_INC`: directory holding `mbjs.h` + `mbjs_runtime.h` (default
  `../libmochiberry`; override at build time).
- Link with OpenSSL `libcrypto` (`-lcrypto`); EVP digests, HMAC, RAND, PBKDF2, AES ciphers, CRYPTO_memcmp.
- No engine symbols at link time — `MBJS_*` resolved through `mbjs_runtime_resolve()`.
