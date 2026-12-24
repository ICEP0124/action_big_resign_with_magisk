#!/usr/bin/env bash
# Partial "big resign": rekey ONLY the supplied Magisk-patched boot image and
# the top-level vbmeta image (boot chain descriptor + top-level signature).
# BSP/SML/trustos and the other chain partitions are deliberately NOT touched.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

DEFAULT_BASE="https://raw.githubusercontent.com/ICEP0124/action_big_resign_with_magisk/main/rekey_inputs"
# The 64 MiB boot image is stored gzip-compressed (16.2 MiB) to keep the repo small.
BOOT_URL="${BOOT_URL:-$DEFAULT_BASE/magisk_patched-28103_mPzdw.img.gz}"
VBMETA_URL="${VBMETA_URL:-$DEFAULT_BASE/vbmeta-sign.img}"

WORK="$ROOT_DIR/.rekey-work"
rm -rf "$WORK"
mkdir -p "$WORK/output" "$WORK/vbmeta/keys"

echo "== 1/6 Download the two source images =="
curl -fL --retry 4 --retry-delay 3 --connect-timeout 20 "$BOOT_URL" -o "$WORK/boot-download.bin"
curl -fL --retry 4 --retry-delay 3 --connect-timeout 20 "$VBMETA_URL" -o "$WORK/vbmeta-original.img"
if gzip -t "$WORK/boot-download.bin" 2>/dev/null; then
  gzip -dc "$WORK/boot-download.bin" > "$WORK/boot-source.img"
else
  cp "$WORK/boot-download.bin" "$WORK/boot-source.img"
fi
sha256sum "$WORK/boot-source.img" "$WORK/vbmeta-original.img" | tee "$WORK/output/input-SHA256SUMS.txt"
BOOT_SIZE_MB=$(( ( $(stat -c%s "$WORK/boot-source.img") + 1024*1024 - 1 ) / (1024*1024) ))

python3 - "$WORK/boot-source.img" "$WORK/vbmeta-original.img" <<'PY'
import pathlib, struct, sys
boot = pathlib.Path(sys.argv[1]).read_bytes()
vbmeta = pathlib.Path(sys.argv[2]).read_bytes()
assert len(boot) >= 64 and boot[-64:-60] == b"AVBf", "boot-source.img has no AVB footer"
assert len(vbmeta) == 0x100000 and vbmeta[:4] == b"AVB0", "vbmeta-original.img is not a 1 MiB AVB image"
assert vbmeta[0xFFE00:0xFFE04] == b"DHTB", "vbmeta-original.img has no DHTB footer"
print(f"Boot source: {len(boot)} bytes; vbmeta source: {len(vbmeta)} bytes; input shape looks right")
PY

echo "== 2/6 Build avbctl (fetches mbedtls-3.6) =="
make -C avbctl

echo "== 3/6 Build the vbmeta signing-script generator from TomKing062's helper repo =="
HELPER_URL="https://github.com/TomKing062/vendor_sprd_proprietories-source_packimage.git"
for attempt in 1 2 3; do
  rm -rf "$WORK/vendor-helpers"
  if git clone --depth 1 "$HELPER_URL" "$WORK/vendor-helpers"; then
    break
  fi
  if [ "$attempt" -eq 3 ]; then
    echo "Failed to clone helper repo after 3 attempts" >&2
    exit 1
  fi
  sleep 5
done
make -C "$WORK/vendor-helpers/sign_vbmeta" clean all
test -x "$WORK/vendor-helpers/sign_vbmeta/generate_sign_script_for_vbmeta"

echo "== 4/6 Re-sign the Magisk-patched boot image with the repo boot key =="
cd "$WORK/vbmeta"
cp "$ROOT_DIR/avbctl/avbctl" ./avbctl
cp "$ROOT_DIR/sign_avb.sh" ./sign_avb.sh
chmod +x avbctl sign_avb.sh
cp "$ROOT_DIR/config/rsa4096_boot.pem" ./rsa4096_boot.pem
cp "$WORK/boot-source.img" "$WORK/boot-signed.img"
# sign_avb.sh: <partition> <image to read AVB info/props from> <image to sign> [fallback size MB]
./sign_avb.sh boot "$WORK/boot-source.img" "$WORK/boot-signed.img" "$BOOT_SIZE_MB" | tee "$WORK/output/boot-sign.log"
cp "$WORK/boot-signed.img" "$WORK/output/boot.img"

echo "== 5/6 Rebuild the top-level vbmeta: swap boot chain key, sign with repo vbmeta key, re-wrap DHTB =="
cp "$WORK/vbmeta-original.img" "$WORK/vbmeta/keys/vbmeta.img"
cp "$WORK/vendor-helpers/sign_vbmeta/generate_sign_script_for_vbmeta" "$WORK/vbmeta/keys/"
chmod +x "$WORK/vbmeta/keys/generate_sign_script_for_vbmeta"
cd "$WORK/vbmeta/keys"
./generate_sign_script_for_vbmeta vbmeta.img | tee "$WORK/output/vbmeta-generator.log"
mv sign_vbmeta.sh ../
mv padding.py ../
cd "$WORK/vbmeta"
sed -i 's|^python avbtool |./avbctl |' sign_vbmeta.sh
grep -q '^\./avbctl make_vbmeta_image ' sign_vbmeta.sh
# Top-level vbmeta key = repo key; boot chain pubkey = repo boot key.
# All other chain public keys extracted by the generator stay untouched.
cp "$ROOT_DIR/config/rsa4096_vbmeta.pem" ./rsa4096_vbmeta.pem
cp "$ROOT_DIR/config/rsa4096_boot_pub.bin" ./keys/rsa4096_boot_pub.bin
chmod +x sign_vbmeta.sh
./sign_vbmeta.sh | tee "$WORK/output/vbmeta-sign.log"
python3 padding.py
cp vbmeta-sign-custom.img "$WORK/output/vbmeta.img"

echo "== 6/6 Independent verification (does not use avbctl) =="
cd "$ROOT_DIR"
python3 tools/verify_rekey.py \
  --boot-signed "$WORK/output/boot.img" \
  --boot-source "$WORK/boot-source.img" \
  --vbmeta-signed "$WORK/output/vbmeta.img" \
  --vbmeta-original "$WORK/vbmeta-original.img" \
  --config-dir "$ROOT_DIR/config" | tee "$WORK/output/verification.log"

cd "$WORK/output"
sha256sum boot.img vbmeta.img > SHA256SUMS.txt
echo "== DONE: signed artifacts are in $WORK/output =="
ls -l "$WORK/output"
cat SHA256SUMS.txt
