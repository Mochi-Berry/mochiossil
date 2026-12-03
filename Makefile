# Build mochiossil native plugin (OpenSSL EVP backend).
#   ENGINE_INC   must hold mbjs.h + mbjs_runtime.h (engine headers).
#   OPENSSL_DIR  a dev tree with include/openssl/ and lib/libcrypto.a.
#               The plugin links libcrypto STATICALLY, so the built DLL carries
#               no libcrypto dependency; ws2_32 and crypt32 are still required
#               (libcrypto's bss_*/winstore_* objects reference them).
ENGINE_INC ?= ../libmochiberry
OPENSSL_DIR ?= /usr
OPENSSL_INC ?= $(OPENSSL_DIR)/include
OPENSSL_LIB ?= $(OPENSSL_DIR)/lib
TARGET ?= mochi_modules/lib/mochiossil_x86_64.dll

.PHONY: build clean

build:
	gcc -shared -O2 -o $(TARGET) mochi_modules/src/mochiossil.c -I$(ENGINE_INC) -Imochi_modules/include -I$(OPENSSL_INC) $(OPENSSL_LIB)/libcrypto.a -lws2_32 -lcrypt32

clean:
	rm -f mochi_modules/lib/*.dll mochi_modules/lib/*.so mochi_modules/lib/*.dylib
