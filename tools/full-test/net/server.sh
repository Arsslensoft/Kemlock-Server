#!/bin/bash
# The debug server reads the pages from /src/web/dist, where it was built: give it that path.
exec bwrap --die-with-parent --tmpfs / --ro-bind /usr /usr --symlink usr/lib64 /lib64 --symlink usr/lib /lib --symlink usr/bin /bin --ro-bind /etc /etc --proc /proc --dev /dev --bind /var /var --bind /tmp /tmp --ro-bind "${REPO:?the folder of this repository, with web/dist built}" /src "${SERVER_BIN:?a kemlock-server built with --features web}" "$@"
