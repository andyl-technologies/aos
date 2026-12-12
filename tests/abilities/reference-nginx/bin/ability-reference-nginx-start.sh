set -eu

instance=$1
exec "$NGINX/bin/nginx" \
  -c "/var/lib/aos/ability-reference/$instance.conf" \
  -p "/var/lib/aos/ability-reference/$instance" \
  -g 'daemon off;'
