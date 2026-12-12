set -eu

instance=$1
printf '%s\n' "$instance" >> /run/ability-nginx-reload.calls
if [ "$instance" = nginx-secondary ] \
    && [ -e /run/ability-force-native-reload-failure ]; then
  echo "deliberate native reload failure for $instance" >&2
  exit 70
fi

exec "$NGINX/bin/nginx" \
  -c "/var/lib/aos/ability-reference/$instance.conf" \
  -p "/var/lib/aos/ability-reference/$instance" \
  -s reload
