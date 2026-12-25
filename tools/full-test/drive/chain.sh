#!/bin/bash
# the scripts one after the other, with a pause that keeps every device under the server's limit
D=~/src/Kemlock/wt/server-scenarios/tools/full-test/scenarios; cd ~/.cache/klavidor-sim
for f in "$@"; do echo "== $f $(date -u +%T)"; T=${T:-150} ./w < $D/$f.js | cut -c1-500; echo; sleep ${PAUSE:-5}; done; echo "== end $(date -u +%T)"
