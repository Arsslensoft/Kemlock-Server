#!/usr/bin/env bash
# Fails when the version a deploy file pins has drifted from the release.
#
#   tools/check-versions.sh
#
# A release is cut by hand (see the "chore: release" commits), and these files carry the version
# outside Cargo.toml, so nothing else moves them:
#   deploy/helm/kemlock-server/Chart.yaml                  appVersion is the image a plain
#                                                          `helm install` pulls: it must be the
#                                                          workspace version.
#   deploy/home-assistant/kemlock-server/config.yaml       the add-on's version is what Home
#   deploy/home-assistant/kemlock-server/Dockerfile        Assistant compares to offer an update:
#                                                          it must be the image tag the Dockerfile
#                                                          builds from.
# The add-on's image is pinned by digest, and a release has no image until its tag is pushed, so the
# Dockerfile may trail the workspace version by a release; it may never be ahead of it.
set -euo pipefail

cd "$(dirname "$0")/.."

fail=0
problem() {
  echo "error: $*" >&2
  fail=1
}

workspace=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -n 1)
chart_app=$(sed -n 's/^appVersion: "\([^"]*\)"$/\1/p' deploy/helm/kemlock-server/Chart.yaml)
addon=$(sed -n 's/^version: "\([^"]*\)"$/\1/p' deploy/home-assistant/kemlock-server/config.yaml)
pinned=$(sed -n 's#^FROM ghcr.io/arsslensoft/kemlock-server:\([0-9][^@ ]*\)@sha256:.*#\1#p' \
  deploy/home-assistant/kemlock-server/Dockerfile)

[ -n "$workspace" ] || problem "no workspace version found in Cargo.toml"
[ -n "$chart_app" ] || problem "no appVersion found in deploy/helm/kemlock-server/Chart.yaml"
[ -n "$addon" ] || problem "no version found in deploy/home-assistant/kemlock-server/config.yaml"
[ -n "$pinned" ] || problem "no pinned image tag found in deploy/home-assistant/kemlock-server/Dockerfile"
[ "$fail" -eq 0 ] || exit 1

if [ "$chart_app" != "$workspace" ]; then
  problem "Chart.yaml appVersion is $chart_app but the workspace is $workspace: a plain helm install would pull the wrong image"
fi
if [ "$addon" != "$pinned" ]; then
  problem "the add-on's config.yaml version is $addon but its Dockerfile builds from $pinned"
fi
newest=$(printf '%s\n%s\n' "$pinned" "$workspace" | sort -V | tail -n 1)
if [ "$newest" != "$workspace" ]; then
  problem "the add-on's Dockerfile pins $pinned, which is newer than the workspace version $workspace"
fi

exit "$fail"
