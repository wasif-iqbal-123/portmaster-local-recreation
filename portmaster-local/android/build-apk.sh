#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_PLATFORM:?Set ANDROID_PLATFORM to the SDK platforms/android-35 directory}"
: "${ANDROID_BUILD_TOOLS:?Set ANDROID_BUILD_TOOLS to the SDK build-tools/35.0.0 directory}"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the Android NDK directory}"
: "${APK_KEYSTORE:?Set APK_KEYSTORE to your private signing keystore}"
: "${APK_STORE_PASS_FILE:?Set APK_STORE_PASS_FILE to a file containing the keystore password}"
: "${APK_KEY_ALIAS:?Set APK_KEY_ALIAS to the signing alias}"
out="${APK_OUT:-$PWD/target/apk}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/native/target}"
export PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/classes" "$stage/dex"
for target in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android; do
    case "$target" in
        aarch64*) abi=arm64-v8a; cc=aarch64-linux-android26-clang ;;
        armv7*) abi=armeabi-v7a; cc=armv7a-linux-androideabi26-clang ;;
        x86_64*) abi=x86_64; cc=x86_64-linux-android26-clang ;;
    esac
    triple=${target//-/_}
    env "CARGO_TARGET_${triple^^}_LINKER=$cc" "CC_$triple=$cc" "AR_$triple=llvm-ar" \
        RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384' \
        cargo build --locked --manifest-path native/Cargo.toml --release --target "$target"
    mkdir -p "$stage/lib/$abi"
    llvm-strip -o "$stage/lib/$abi/libportmaster_android.so" "$CARGO_TARGET_DIR/$target/release/libportmaster_android.so"
done
javac --release 8 -classpath "$ANDROID_PLATFORM/android.jar" -d "$stage/classes" src/com/portmaster/local/*.java
jar cf "$stage/classes.jar" -C "$stage/classes" .
"$ANDROID_BUILD_TOOLS/d8" --min-api 26 --lib "$ANDROID_PLATFORM/android.jar" --output "$stage/dex" "$stage/classes.jar"
"$ANDROID_BUILD_TOOLS/aapt2" link -I "$ANDROID_PLATFORM/android.jar" \
    --manifest AndroidManifest.xml -A assets -o "$stage/raw.apk"
cp "$stage/dex/classes.dex" "$stage/"
(cd "$stage" && zip -q -r raw.apk classes.dex lib)
"$ANDROID_BUILD_TOOLS/zipalign" -f -P 16 4 "$stage/raw.apk" "$stage/aligned.apk"
file="$out/Portmaster-Local_0.1.5_android.apk"
"$ANDROID_BUILD_TOOLS/apksigner" sign --v4-signing-enabled false --ks "$APK_KEYSTORE" --ks-key-alias "$APK_KEY_ALIAS" \
    --ks-pass "file:$APK_STORE_PASS_FILE" --out "$file" "$stage/aligned.apk"
"$ANDROID_BUILD_TOOLS/apksigner" verify --verbose "$file"
"$ANDROID_BUILD_TOOLS/aapt" dump badging "$file" | grep -E '^(package:|sdkVersion:|targetSdkVersion:|native-code:)'
