#!/bin/sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
QUICTLS_DIR="$SCRIPT_DIR/quictls"
INSTALL_DIR="$QUICTLS_DIR/install"

if [ -f "$INSTALL_DIR/lib64/libssl.a" ] || [ -f "$INSTALL_DIR/lib/libssl.a" ]; then
    echo "quictls already built in $INSTALL_DIR — skip (remove to rebuild)"
    exit 0
fi

echo "Building quictls..."
cd "$QUICTLS_DIR"
./Configure --prefix="$INSTALL_DIR" --openssldir="$INSTALL_DIR/ssl" no-tests
make -j"$(nproc)"
make install_sw
echo "quictls installed to $INSTALL_DIR"
