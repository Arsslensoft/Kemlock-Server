#!/bin/bash
export KEMLOCK_DOMAIN=http://localhost:18100 KEMLOCK_ADDRESS=127.0.0.1 KEMLOCK_PORT=18100 KEMLOCK_DATA_FOLDER=$HOME/.cache/klavidor-sim/srv/data-c NO_COLOR=1 KEMLOCK_RATE_SIGN_IN_PER_MINUTE=100 KEMLOCK_LOG_LEVEL=info
exec $HOME/.cache/klavidor-sim/server.sh > $HOME/.cache/klavidor-sim/srv/server-c.log 2>&1
