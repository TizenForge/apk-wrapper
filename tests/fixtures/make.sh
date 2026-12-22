#!/usr/bin/env bash
# Makes the APKs of the tests with new keys. Usage: ANDROID_JAR=<android.jar of platform 31> tests/fixtures/make.sh
# It needs aapt2, apksigner, openssl, zip and python3. The private keys stay in a temporary folder.
set -euo pipefail
out=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

new_key() {
  openssl req -x509 -newkey "$2" ${3:+-pkeyopt "$3"} -nodes -days 10000 -subj "/CN=$1" -keyout "$1.pem" -out "$1.crt" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$1.pem" -outform DER -out "$1.pk8"
  openssl x509 -in "$1.crt" -outform DER -out "$out/$1.der"
}
new_key old rsa:2048
new_key new rsa:2048
new_key ec ec ec_paramgen_curve:P-256
new_key md5 rsa:2048

png() {
  python3 - "$1" <<'P'
import struct, sys, zlib
size = int(sys.argv[1])
chunk = lambda kind, data: struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
rows = (b"\0" + b"\x20\x80\xc0" * size) * size
sys.stdout.buffer.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
P
}
mkdir -p res/{values,values-de,drawable-mdpi,drawable-xhdpi} lib/{armeabi-v7a,x86}
png 4 > res/drawable-mdpi/icon.png
png 8 > res/drawable-xhdpi/icon.png
echo '<resources><string name="label">Test &amp; &lt;App></string></resources>' > res/values/strings.xml
echo '<resources><string name="label">Prüfung</string></resources>' > res/values-de/strings.xml
echo 'not a real dex file' > classes.dex
echo 'not a real library' | tee lib/armeabi-v7a/libtest.so > lib/x86/libtest.so
aapt2 compile --dir res -o res.zip

unsigned() {
  cat > AndroidManifest.xml <<X
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.Test" android:versionCode="$3" android:versionName="1.$3">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="$2" />
  <application android:label="@string/label" android:icon="@drawable/icon" />
</manifest>
X
  aapt2 link --manifest AndroidManifest.xml -I "$ANDROID_JAR" -o "$1" res.zip
  zip -qXD "$1" classes.dex lib/*/*
}
unsigned target28.apk 28 7
unsigned target33.apk 33 7
unsigned update.apk 33 8

# An app with splits: the base, the libraries of one ABI and the pictures of one density.
mkdir -p splits/res/drawable-xxhdpi
cp -r res splits
png 12 > splits/res/drawable-xxhdpi/icon.png
aapt2 compile --dir splits/res -o splits.zip
cat > AndroidManifest.xml <<X
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.Test" android:versionCode="7" android:versionName="1.7" android:isSplitRequired="true">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33" />
  <application android:label="@string/label" android:icon="@drawable/icon" />
</manifest>
X
aapt2 link --manifest AndroidManifest.xml -I "$ANDROID_JAR" -o base.apk --split density.apk:xxhdpi splits.zip
zip -qXD base.apk classes.dex
abi_split() {
  cat > AndroidManifest.xml <<X
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.Test" android:versionCode="$2" split="config.armeabi_v7a">
  <application android:hasCode="false" />
</manifest>
X
  aapt2 link --manifest AndroidManifest.xml -I "$ANDROID_JAR" -o "$1"
  zip -qXD "$1" lib/armeabi-v7a/*
}
abi_split abi.apk 7
abi_split abi-update.apk 8

sign() {
  local name=$1 input=$2
  shift 2
  apksigner sign --v4-signing-enabled false --out "$out/$name.apk" --in "$input" "$@"
}
only() { echo "--v1-signing-enabled $1 --v2-signing-enabled $2 --v3-signing-enabled $3"; }
old="--key old.pk8 --cert old.crt"
new="--key new.pk8 --cert new.crt"
ec="--key ec.pk8 --cert ec.crt"
# shellcheck disable=SC2046,SC2086
{
  sign v1 target28.apk $(only true false false) $old
  sign v1-ec target28.apk $(only true false false) $ec
  # An old jarsigner uses MD5 for the signature block. apksigner does not.
  cp "$out/v1.apk" "$out/v1-md5.apk"
  block=$(unzip -Z1 "$out/v1.apk" 'META-INF/*.RSA')
  mkdir -p META-INF
  unzip -p "$out/v1.apk" "${block%.RSA}.SF" | openssl smime -sign -md md5 -noattr -binary -outform DER -signer md5.crt -inkey md5.pem -out "$block"
  zip -qX "$out/v1-md5.apk" "$block"
  sign v1-target33 target33.apk $(only true false false) $old
  sign v1-v2 target28.apk $(only true true false) $old
  sign v2-v3 target33.apk $(only false true true) $old
  sign v2-ec target33.apk $(only false true false) $ec
  sign v2-two target33.apk $(only false true false) $old --next-signer $ec
  apksigner rotate --out lineage --old-signer $old --new-signer $new
  apksigner rotate --out no-data --old-signer $old --set-installed-data false --new-signer $new
  sign rotated update.apk $(only false true true) --rotation-min-sdk-version 28 --lineage lineage $old --next-signer $new
  sign rotated-no-data update.apk $(only false true true) --rotation-min-sdk-version 28 --lineage no-data $old --next-signer $new
  sign split-base base.apk $(only false true true) $old
  for name in density abi abi-update; do
    sign "split-$name" $name.apk --min-sdk-version 21 $(only false true true) $old
  done
  sign split-abi-ec abi.apk --min-sdk-version 21 $(only false true true) $ec
  # Only Android 13 and higher use the new key of this APK.
  sign rotated-33 update.apk $(only false true true) --rotation-min-sdk-version 33 --lineage lineage $old --next-signer $new
}
