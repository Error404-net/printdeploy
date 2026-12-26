#!/bin/sh
# Runs as root so it can fix up a freshly-mounted DATA_DIR before the app ever touches it --
# needed because a bind-mounted volume (docker-compose) or an Azure Files share (the ARM
# template in deploy/) arrives with whatever ownership the host/mount gave it, not whatever
# the image set at build time. Falls back to running as root if the mount won't allow chown
# at all (e.g. some network filesystems), rather than crash-looping.
set -e
DATA_DIR="${DATA_DIR:-/data}"

if chown -R app:app "$DATA_DIR" 2>/dev/null; then
    exec su -s /bin/sh app -c "waitress-serve --port=8080 --call app.main:from_env"
fi
echo "entrypoint: could not chown $DATA_DIR to 'app' (mount may not support it) -- running as root" >&2
exec waitress-serve --port=8080 --call app.main:from_env
