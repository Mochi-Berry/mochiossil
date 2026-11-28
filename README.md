# mochiossil

OpenSSL EVP-backed crypto primitives for MochiBerry, as a native-first module.

`mochiossil` is the cross-platform OpenSSL port of `mochicrypto`. It exposes the
same C ABI surface (hash / HMAC / PBKDF2 / AES-GCM-CBC-CTR / random /
timing-safe compare) but is backed by **OpenSSL EVP** instead of Windows
BCrypt, so the same binary builds and runs on Windows and on Linux/Android ARM
(Termux) against `libcrypto`.

## Layout

```
mochiossil/
├── manifest.json          # package descriptor (layer: package)
├── node_modules/          # JS face
│   ├── manifest.json      # layer: js_face
│   └── src/index.js       # 1:1 binding over the native binary
├── mochi_modules/         # native core
│   ├── manifest.json      # layer: native_core
│   ├── src/mochiossil.c   # OpenSSL EVP implementation
│   ├── include/           # mochiossil.h / mochiossil_abi.h (ABI contract)
│   ├── lib/mochiossil_x86_64.dll
│   └── script/index.js
├── docs/                  # architecture, ABI reference, security notes
├── selftest/mochiossil_xcheck.js
└── LICENSE (MIT)
```

## Native ABI

Single entry point `mbjs_init_module(MBJSContext*, const char*)`; registers 16
C functions via `NewCModule` / `AddModuleExportList` / `SetModuleExportList`:

```
randomHex(n)  md5Hex(d)  sha1Hex(d)  sha256Hex(d)  sha384Hex(d)  sha512Hex(d)
hmacSha1Hex(k,d)  hmacSha256Hex(k,d)  hmacSha512Hex(k,d)
pbkdf2Hex(pw,salt,iters,len,hash)
aesGcmEncryptHex(key,iv,aad,data) -> {"data":hex,"tag":hex}
aesGcmDecryptHex(key,iv,aad,data,tag) -> hex ("" on auth failure)
aesCtrCryptHex(key,iv,data)  aesCbcEncryptHex(key,iv,data)  aesCbcDecryptHex(key,iv,data)
timingSafeEqual(a,b)
```

Inputs are hex strings; outputs are hex. C functions that throw MUST return
`MBJS_EXCEPTION` (see `mochi_modules/include/mochiossil_abi.h`). Engine symbols
(`MBJS_*`) are resolved through `mbjs_runtime_resolve()` at load time — the
module never links `mbjs.exe`.

## Build

The Windows `x86_64` DLL is checked in at `mochi_modules/lib/mochiossil_x86_64.dll`.
To rebuild:

```sh
make build ENGINE_INC=../libmochiberry OPENSSL_INC=/usr/include
```

`ENGINE_INC` must contain `mbjs.h` + `mbjs_runtime.h`; `OPENSSL_INC` must contain
`openssl/`. Link with `-lcrypto`.

## Verification

`selftest/mochiossil_xcheck.js` checks the primitives against independent
oracles (Python `hashlib`/`hmac`, RFC 4231 HMAC-SHA256, RFC AES-GCM vectors).
Verified on:

- Windows x86_64: 16/16 (RFC 4231 case 2, MD5/SHA1/SHA256/SHA384/SHA512,
  AES-GCM/CBC/CTR round-trips, auth-failure -> "", timing-safe compare,
  PBKDF2, RAND).
- Linux/Android ARM (Termux, OpenSSL 3.6.5): 14/14 native vectors.

## License

MIT — see `LICENSE`.
