#!/bin/bash
set -euo pipefail

MBEDTLS_VERSION=4.3.0
MBEDTLS_COMMIT=eafb4a72592addfd5ba1326caad2f3e9adef49ad
BUILD_DIR=mbedtls-lib/build/mbedtls-${MBEDTLS_VERSION}
DLEXT="${DLEXT:-so}"
OSARCH="${OSARCH:-linux-x86-64}"
CMAKE_EXTRA="${CMAKE_EXTRA:-}"
LIB_DIR="mbedtls-lib/bin/$OSARCH"

# prepare build directory
mkdir -p mbedtls-lib/build
rm -rf ${BUILD_DIR}

# Clone the repository for MbedTLS 4.0.0+
echo "Cloning MbedTLS ${MBEDTLS_VERSION}..."
git clone --depth 1 --branch v${MBEDTLS_VERSION} --recurse-submodules --shallow-submodules https://github.com/Mbed-TLS/mbedtls.git ${BUILD_DIR}

# Verify cloned commit against pinned hash
CLONED_COMMIT=$(git -C "${BUILD_DIR}" rev-parse HEAD)
if [ "${CLONED_COMMIT}" != "${MBEDTLS_COMMIT}" ]; then
    echo "ERROR: Cloned commit ${CLONED_COMMIT} does not match expected pin ${MBEDTLS_COMMIT}" >&2
    exit 1
fi
echo "Verified upstream commit pin: ${CLONED_COMMIT}"

# install python requirements
python3 -m pip install -r ${BUILD_DIR}/scripts/basic.requirements.txt

# Add framework to Python path if it exists (needed for MbedTLS 3.6.0+)
if [ -d "${BUILD_DIR}/framework" ]; then
    export PYTHONPATH="${BUILD_DIR}/framework:${PYTHONPATH:-}"
fi

# configure
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/include/mbedtls/mbedtls_config.h" unset MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/include/mbedtls/mbedtls_config.h" set MBEDTLS_SSL_DTLS_CONNECTION_ID

# Enable threading support
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/tf-psa-crypto/include/psa/crypto_config.h" set MBEDTLS_THREADING_C
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/tf-psa-crypto/include/psa/crypto_config.h" set MBEDTLS_THREADING_PTHREAD

# Performance
# 4 KB record buffers instead of 16 KB: smaller contexts and sessions, less to copy per record
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/include/mbedtls/mbedtls_config.h" set MBEDTLS_SSL_IN_CONTENT_LEN 4096
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/include/mbedtls/mbedtls_config.h" set MBEDTLS_SSL_OUT_CONTENT_LEN 4096
# Everest X25519 for ECDHE
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/tf-psa-crypto/include/psa/crypto_config.h" set MBEDTLS_ECDH_VARIANT_EVEREST_ENABLED
# Armv8 SHA-256 instructions when the CPU has them (no effect on x86-64)
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/tf-psa-crypto/include/psa/crypto_config.h" set MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT
# PSA skips copying caller buffers: callers and PSA share one process
python3 ${BUILD_DIR}/scripts/config.py -f "${BUILD_DIR}/tf-psa-crypto/include/psa/crypto_config.h" set MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS

echo "Configuring CMake..."
cmake \
  -S "${BUILD_DIR}" \
  -B "${BUILD_DIR}"/build \
  -DUSE_SHARED_MBEDTLS_LIBRARY=On \
  -DCMAKE_BUILD_TYPE=Release \
  ${CMAKE_EXTRA}

echo "Building MbedTLS..."
cmake --build "${BUILD_DIR}"/build --parallel --target lib

# create single shared library
mkdir -p ${LIB_DIR}
rm -f ${LIB_DIR}/* 2>/dev/null || true

# copy shared libraries
cp "${BUILD_DIR}/build/library/libmbedtls.${DLEXT}" "${LIB_DIR}/libmbedtls.${DLEXT}"
cp "${BUILD_DIR}/build/library/libmbedx509.${DLEXT}" "${LIB_DIR}/libmbedx509.${DLEXT}"
cp "${BUILD_DIR}/build/library/libtfpsacrypto"*.${DLEXT} "${LIB_DIR}/libtfpsacrypto.${DLEXT}"

# generate kotlin object with memory sizes
gcc mbedtls-lib/mbedtls_sizeof_generator.c \
    -I${BUILD_DIR}/include \
    -I${BUILD_DIR}/tf-psa-crypto/include \
    -I${BUILD_DIR}/tf-psa-crypto/drivers/builtin/include \
    -o mbedtls-lib/build/mbedtls_sizeof_generator
./mbedtls-lib/build/mbedtls_sizeof_generator > kotlin-mbedtls/src/main/kotlin/org/opencoap/ssl/MbedtlsSizeOf.kt
