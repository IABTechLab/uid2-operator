#!/usr/bin/env bash

# confcom marks image ENV rules optional. The operator needs both to start in enclave mode.
policy=$1
for setting in enclave_platform=azure-cc IDENTITY_SCOPE=UID2; do
  optional="\"pattern\":\"$setting\",\"required\":false,\"strategy\":\"string\""
  required="${optional/false/true}"
  sed -i.bak "s/$optional/$required/g" "$policy" || exit 1
  rm -f "$policy.bak"
  if ! grep -Fq "$required" "$policy"; then
    echo "Missing required rule for $setting in the generated policy" >&2
    exit 1
  fi
done
