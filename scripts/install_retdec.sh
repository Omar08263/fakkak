#!/bin/sh
# Install a minimal RetDec v5.0 (prebuilt x86-64 Linux release) for Fakkak Fusion.
# On non-x86 hosts it runs under qemu-user (apt install qemu-user libc6-dev-amd64-cross);
# the three x86-64 shared libs it needs (libcrypto3, zlib, zstd) are taken from Debian .debs.
# Usage: scripts/install_retdec.sh [DEST]   then: export FAKKAK_RETDEC=DEST/retdec-decompiler
set -eu
DEST="${1:-$HOME/.local/share/fakkak/retdec}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
URL=https://github.com/avast/retdec/releases/download/v5.0/RetDec-v5.0-Linux-Release.tar.xz
curl -sL -o "$TMP/r.tar.xz" "$URL"
python3 -c "import tarfile,sys; tarfile.open(sys.argv[1]).extractall(sys.argv[2])" "$TMP/r.tar.xz" "$TMP/r"
mkdir -p "$DEST/bin" "$DEST/share/retdec/support/generic" "$DEST/x64lib"
cp "$TMP/r/bin/retdec-decompiler" "$DEST/bin/"
cp "$TMP/r/share/retdec/"*.json "$TMP/r/share/retdec/"LICENSE* "$DEST/share/retdec/"
cp -r "$TMP/r/share/retdec/support/ordinals" "$TMP/r/share/retdec/support/"version* "$DEST/share/retdec/support/"
if [ "$(uname -m)" != "x86_64" ]; then
  B=http://deb.debian.org/debian/pool/main
  for p in "o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb" "z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb" \
           "libz/libzstd/libzstd1_1.4.8+dfsg-2.1_amd64.deb"; do
    curl -sL -o "$TMP/p.deb" "$B/$p"; dpkg-deb -x "$TMP/p.deb" "$TMP/x"
  done
  cp -aL "$TMP/x/usr/lib/x86_64-linux-gnu/"lib*.so* "$DEST/x64lib/" 2>/dev/null || true
fi
cat > "$DEST/retdec-decompiler" <<'W'
#!/bin/sh
D="$(cd "$(dirname "$0")" && pwd)"
if [ "$(uname -m)" = "x86_64" ]; then exec env LD_LIBRARY_PATH="$D/x64lib" "$D/bin/retdec-decompiler" "$@"; fi
exec qemu-x86_64 -L /usr/x86_64-linux-gnu -E LD_LIBRARY_PATH="$D/x64lib" "$D/bin/retdec-decompiler" "$@"
W
chmod +x "$DEST/retdec-decompiler"
echo "export FAKKAK_RETDEC=$DEST/retdec-decompiler"
