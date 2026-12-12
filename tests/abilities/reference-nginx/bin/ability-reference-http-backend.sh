set -eu

application=$1
port=$2
exec "$PYTHON3/bin/python3" -m http.server "$port" \
  --bind 127.0.0.1 \
  --directory "/var/lib/aos/ability-reference/backends/$application"
