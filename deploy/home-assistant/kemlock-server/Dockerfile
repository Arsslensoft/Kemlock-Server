# Home Assistant add-on image: the official Klavidor Server image's binaries on Home Assistant's
# base image.
#
# The official image is built from scratch (no shell), and an add-on needs a shell to turn its
# options (/data/options.json) into settings. Its binaries are static, so this takes them from the
# official image by version and runs them under the base image's s6 and bashio.
#
# The base images are pinned by digest: the BUILD_FROM default below and the three lines of
# build.yaml. They are moved by hand: Dependabot's docker parser most likely ignores an ARG default
# (it reads FROM lines), so do not wait for it to propose a new base image. When you move one, move
# the others.
#
# The Klavidor Server image the binaries come from is pinned by digest too, at a released version:
# the tag says which release, the digest is what is built. Home Assistant passes no version of its
# own for it, and a release only pushes a major tag from 1.0 on. Dependabot reads this FROM line and
# proposes the next release with its digest; move config.yaml's version in the same pull request
# (tools/check-versions.sh, run by CI, fails when the two differ). By
# hand, the digest is
#   docker buildx imagetools inspect ghcr.io/arsslensoft/klavidor-server:<version> --format '{{.Manifest.Digest}}'
# 0.4.1 exists under the image's old name only (kemlock-server). When moving to 0.5.0 or later,
# change the name in the FROM line to klavidor-server too: Dependabot keeps the name it reads.
ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:3.22@sha256:1967b25b597a43fa46ce3eef5267b525e946d559d0b397c60af717dde15a2696

FROM ghcr.io/arsslensoft/kemlock-server:0.4.1@sha256:71d689e71883461fa4339dcc6c9b973b2fa1ed7c8adb40b4810756c05c8962c8 AS kemlock

FROM ${BUILD_FROM}
# The add-on's init (s6) and run.sh start as root, to read the options and fix the ownership of
# /data; run.sh then drops to this user (su-exec) before it starts the server, so the server
# itself never runs as root. The fixed ids keep the ownership of /data the same across rebuilds.
RUN apk add --no-cache su-exec \
    && addgroup -S -g 10001 kemlock \
    && adduser -S -D -H -u 10001 -G kemlock -s /sbin/nologin kemlock
COPY --from=kemlock /usr/local/bin/kemlock-server /usr/local/bin/
COPY --from=kemlock /usr/share/doc/kemlock-server/ /usr/share/doc/kemlock-server/
COPY run.sh /run.sh
RUN chmod a+x /run.sh
CMD ["/run.sh"]
