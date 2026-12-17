#!/bin/sh
# Assembles a release folder from a build: scripts/package.sh BUILD_DIR OUT_DIR
set -eu
build=$1
out=$2
mkdir -p "$out/model"
cp "$build/waf-proxy" "$build/dazy" LICENSE NOTICE "$out/"
cp training/models/waap.data training/models/waap-trees.json "$out/model/"
# the dashboard's pages, when built (cd dashboard && npm ci && npm run build)
if [ -d dashboard/dist ]; then
  cp -R dashboard/dist "$out/dashboard"
fi
