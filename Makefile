# Build mochiossil native plugin (OpenSSL EVP backend).
# ENGINE_INC must hold mbjs.h + mbjs_runtime.h; OPENSSL_INC must hold openssl/.
ENGINE_INC ?= ../libmochiberry
OPENSSL_INC ?= /usr/include
TARGET ?= mochi_modules/lib/mochiossil_x86_64.dll

.PHONY: build clean

build:
	gcc -shared -O2 -o $(TARGET) mochi_modules/src/mochiossil.c -I$(ENGINE_INC) -Imochi_modules/include -I$(OPENSSL_INC) -lcrypto

clean:
	rm -f mochi_modules/lib/*.dll mochi_modules/lib/*.so mochi_modules/lib/*.dylib
