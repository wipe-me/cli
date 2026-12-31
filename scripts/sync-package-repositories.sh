#!/usr/bin/env bash

set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 || ( $# -eq 4 && "$4" != "--replace" ) ]]; then
  echo "usage: sync-package-repositories.sh <artifacts-dir> <stable|preview> <working-dir> [--replace]" >&2
  echo "--replace permanently removes every other package from the selected channel" >&2
  exit 2
fi

artifacts_dir=$1
channel=$2
working_dir=$3
replace=${4:-}

# This value becomes part of the paths that --replace deletes.
if [[ "$channel" != "stable" && "$channel" != "preview" ]]; then
  echo "unsupported channel: $channel" >&2
  exit 2
fi

: "${CF_R2_ACCOUNT_ID:?CF_R2_ACCOUNT_ID is required}"
: "${CF_R2_ACCESS_KEY_ID:?CF_R2_ACCESS_KEY_ID is required}"
: "${CF_R2_SECRET_ACCESS_KEY:?CF_R2_SECRET_ACCESS_KEY is required}"
: "${CF_R2_BUCKET:?CF_R2_BUCKET is required}"

export AWS_ACCESS_KEY_ID=$CF_R2_ACCESS_KEY_ID
export AWS_SECRET_ACCESS_KEY=$CF_R2_SECRET_ACCESS_KEY
export AWS_DEFAULT_REGION=auto

endpoint="https://${CF_R2_ACCOUNT_ID}.r2.cloudflarestorage.com"
repository_dir="$working_dir/repository"

channel_paths=("apt/pool/$channel" "apt/dists/$channel" "rpm/$channel")
download_options=()
if [[ -n "$replace" ]]; then
  if [[ -n "$(ls -A "$repository_dir" 2>/dev/null)" ]]; then
    echo "--replace needs an empty working directory: $repository_dir" >&2
    exit 1
  fi
  # Leave the channel's current packages out, so its metadata is rebuilt without them.
  for path in "${channel_paths[@]}"; do
    download_options+=(--exclude "$path/*")
  done
fi

mkdir -p "$repository_dir"
aws s3 sync \
  "s3://$CF_R2_BUCKET/" \
  "$repository_dir/" \
  "${download_options[@]}" \
  --endpoint-url "$endpoint" \
  --no-progress

"$(dirname "$0")/publish-package-repositories.sh" \
  "$artifacts_dir" \
  "$repository_dir" \
  "$channel"

aws s3 sync \
  "$repository_dir/" \
  "s3://$CF_R2_BUCKET/" \
  --endpoint-url "$endpoint" \
  --no-progress

# Remove old objects only after the new packages and metadata are uploaded.
if [[ -n "$replace" ]]; then
  for path in "${channel_paths[@]}"; do
    aws s3 sync \
      "$repository_dir/$path/" \
      "s3://$CF_R2_BUCKET/$path/" \
      --delete \
      --endpoint-url "$endpoint" \
      --no-progress
  done
fi

echo "published Wipe.me $channel package repositories"
