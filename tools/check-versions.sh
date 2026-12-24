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
#   compose.yaml, deploy/proxy/traefik/compose.yaml, deploy/podman/kemlock.container,
#   deploy/unraid/kemlock-server.xml, deploy/truenas/kemlock-server/ix_values.yaml
#                                                          the floating image tag is the release
#                                                          series: MAJOR.MINOR before 1.0 (a 0.x
#                                                          minor may break things, and release.yml
#                                                          publishes no `1` tag for it), MAJOR from
#                                                          1.0.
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
# The add-on may pin either image name: up to 0.4.1 the image was published as kemlock-server only.
pinned=$(sed -n -E 's#^FROM ghcr\.io/arsslensoft/(klavidor|kemlock)-server:([0-9][^@ ]*)@sha256:.*#\2#p' \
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

# The series tag the deploy files float on: what `type=semver,pattern={{major}}.{{minor}}` or
# `{{major}}` of release.yml publishes for this version.
IFS=. read -r major minor _ <<<"$workspace"
if [ "$major" = "0" ]; then series="$major.$minor"; else series="$major"; fi
tag_in() { # file, sed expression that prints the image tag
  sed -n "$2" "$1" | head -n 1
}
check_series() {
  local file=$1 found=$2
  if [ -z "$found" ]; then
    problem "$file: no klavidor-server image tag found"
  elif [ "$found" != "$series" ]; then
    problem "$file floats on image tag $found but the release series is $series"
  fi
}
check_series compose.yaml "$(tag_in compose.yaml 's#^ *image: ghcr.io/arsslensoft/klavidor-server:\([^ ]*\) *$#\1#p')"
check_series deploy/proxy/traefik/compose.yaml "$(tag_in deploy/proxy/traefik/compose.yaml 's#^ *image: ghcr.io/arsslensoft/klavidor-server:\([^ ]*\) *$#\1#p')"
check_series deploy/podman/kemlock.container "$(tag_in deploy/podman/kemlock.container 's#^Image=ghcr.io/arsslensoft/klavidor-server:\(.*\)$#\1#p')"
check_series deploy/unraid/kemlock-server.xml "$(tag_in deploy/unraid/kemlock-server.xml 's#^ *<Repository>ghcr.io/arsslensoft/klavidor-server:\([^<]*\)</Repository>#\1#p')"
check_series deploy/truenas/kemlock-server/ix_values.yaml "$(tag_in deploy/truenas/kemlock-server/ix_values.yaml 's#^ *tag: "\([^"]*\)" *$#\1#p')"

exit "$fail"
