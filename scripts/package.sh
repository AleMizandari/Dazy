#!/bin/sh
# Assembles a release folder from a build: scripts/package.sh BUILD_DIR OUT_DIR
set -eu
build=$1
out=$2
mkdir -p "$out/model"
cp "$build/waf-proxy" "$build/dazy" "$build/waf-events" LICENSE NOTICE "$out/"
cp training/models/waap.data training/models/waap-trees.json "$out/model/"
# the browser sensor and the dashboard's pages, when built
# (cd sensor && npm ci && npm run build; the same in dashboard)
if [ -d sensor/dist ]; then
  cp -R sensor/dist "$out/sensor"
fi
if [ -d dashboard/dist ]; then
  cp -R dashboard/dist "$out/dashboard"
fi
