set -eu

"$COREUTILS/bin/install" -d -o root -g root -m 0700 \
  /var/lib/aos \
  /var/lib/aos/ability-reference \
  /var/lib/aos/ability-reference/nginx-main \
  /var/lib/aos/ability-reference/nginx-secondary \
  /var/lib/aos/ability-runtime/managed-configuration \
  /var/lib/aos/ability-runtime/managed-configuration/candidates \
  /var/lib/aos/ability-runtime/managed-configuration/revisions \
  /var/lib/aos/ability-runtime/nginx \
  /var/lib/aos/ability-runtime/nginx/candidates \
  /var/lib/aos/ability-runtime/nginx/validations \
  /var/lib/aos/ability-runtime/nginx/associations \
  /var/lib/aos/ability-runtime/nginx/sandbox
"$COREUTILS/bin/install" -d -o root -g root -m 0755 \
  /var/lib/aos/ability-reference/backends \
  /var/lib/aos/ability-reference/backends/app-a \
  /var/lib/aos/ability-reference/backends/app-b \
  /var/lib/aos/ability-reference/backends/app-c
