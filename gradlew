#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ -n "${PRF_WALLET_JAVA_HOME:-}" ]; then
  JAVA_HOME=$PRF_WALLET_JAVA_HOME
elif [ -x /usr/libexec/java_home ]; then
  JAVA_HOME=$(/usr/libexec/java_home -v 17)
fi
export JAVA_HOME

if [ -n "${PRF_WALLET_ANDROID_HOME:-}" ]; then
  ANDROID_HOME=$PRF_WALLET_ANDROID_HOME
elif [ -z "${ANDROID_HOME:-}" ] && [ -d "$HOME/Library/Android/sdk" ]; then
  ANDROID_HOME=$HOME/Library/Android/sdk
fi
export ANDROID_HOME

cd "$ROOT_DIR/apps/android"
exec ./gradlew "$@"
