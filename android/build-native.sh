#!/bin/sh
# Builds libnekoims.so with the NDK and puts it in the app's jniLibs.
#
#   android/build-native.sh [abi]        (default arm64-v8a)
#
# ANDROID_NDK_HOME (or ANDROID_HOME/ndk/<newest>) picks the NDK.
set -eu

ABI=${1:-arm64-v8a}
API=29  # AAudio (26), transport-mode IpSecManager (28)
ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
	for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
	    /opt/homebrew/share/android-commandlinetools "$HOME/Library/Android/sdk"; do
		[ -n "$sdk" ] && [ -d "$sdk/ndk" ] || continue
		ANDROID_NDK_HOME=$sdk/ndk/$(ls "$sdk/ndk" | sort -V | tail -1)
		break
	done
fi
[ -f "${ANDROID_NDK_HOME:-}/build/cmake/android.toolchain.cmake" ] ||
	{ echo "no NDK, set ANDROID_NDK_HOME" >&2; exit 1; }

BUILD=$ROOT/build-android-$ABI
cmake -S "$ROOT" -B "$BUILD" -G Ninja \
	-DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
	-DANDROID_ABI="$ABI" \
	-DANDROID_PLATFORM=android-$API \
	-DANDROID_STL=c++_static \
	-DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD" --target nekoims

OUT=$ROOT/android/app/src/main/jniLibs/$ABI
mkdir -p "$OUT"
cp "$BUILD/libnekoims.so" "$OUT/"
"$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-strip --strip-unneeded "$OUT/libnekoims.so"
ls -l "$OUT/libnekoims.so"
