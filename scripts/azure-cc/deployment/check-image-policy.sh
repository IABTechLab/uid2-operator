#!/usr/bin/env bash

for setting in enclave_platform=azure-cc IDENTITY_SCOPE=UID2; do
  if ! grep -Eq '"pattern":"'"$setting"'","required":(true|false),"strategy":"string"' "$1"; then
    echo "Missing fixed environment rule for $setting in the generated policy" >&2
    exit 1
  fi
done
