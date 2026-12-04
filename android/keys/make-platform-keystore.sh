#!/bin/sh
# The system flavor runs as android.uid.system, which needs the APK signed
# with the device's platform key. Builds signed with AOSP's public test keys
# ("test-keys" in ro.build.tags, e.g. GloDroid's) accept AOSP's platform key,
# which this fetches and turns into keys/platform.p12 (password "android").
# Never use it for a release-keys device: it won't install there anyway.
set -eu
cd "$(dirname "$0")"
base=https://android.googlesource.com/platform/build/+/refs/heads/main/target/product/security
curl -sfL "$base/platform.pk8?format=TEXT" | base64 -d > platform.pk8
curl -sfL "$base/platform.x509.pem?format=TEXT" | base64 -d > platform.x509.pem
openssl pkcs8 -inform DER -nocrypt -in platform.pk8 -out platform.key.pem
openssl pkcs12 -export -in platform.x509.pem -inkey platform.key.pem \
	-name platform -out platform.p12 -passout pass:android
rm -f platform.key.pem
openssl x509 -in platform.x509.pem -noout -fingerprint -sha256
