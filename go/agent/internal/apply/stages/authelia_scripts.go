package stages

// autheliaSpoolMigration is mail_relay_spool.yml's shell script, word for word
// (templated like the task).
const autheliaSpoolMigration = `set -euo pipefail

lock_file=/run/easy-ha-proxy/authelia-mail.lock
install -d -m 0750 "${lock_file%/*}"
umask 077
exec 9>"${lock_file}"
flock --exclusive --wait 30 9

if ! docker inspect mail_relay >/dev/null 2>&1; then
  count="$(docker ps -a --filter name='^/mail_relay$' --format '{{ '{{' }}.Names{{ '}}' }}' | wc -l)"
  [ "${count}" -eq 0 ] || exit 20
  exit 0
fi

relay_was_running="$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' mail_relay)"
spool_name="$(docker inspect --format '{{ '{{' }}range .Mounts{{ '}}' }}{{ '{{' }}if eq .Destination "/var/spool/postfix"{{ '}}' }}{{ '{{' }}.Name{{ '}}' }}{{ '{{' }}end{{ '}}' }}{{ '{{' }}end{{ '}}' }}' mail_relay)"
[ "${spool_name}" != easy-ha-proxy-mail-relay-spool ] || exit 0

authelia_container={{ authelia_container_name | quote }}
authelia_was_running="$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' -- "${authelia_container}")"
migrated=no

recover() {
  rc=$?
  [ "${rc}" -ne 0 ] || return 0
  set +e
  recovery_failed=no
  if [ "${relay_was_running}" = true ]; then
    docker start mail_relay >/dev/null 2>&1 || recovery_failed=yes
    [ "$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' mail_relay 2>/dev/null)" = true ] || recovery_failed=yes
  else
    docker stop mail_relay >/dev/null 2>&1 || true
  fi
  if [ "${authelia_was_running}" = true ]; then
    docker start -- "${authelia_container}" >/dev/null 2>&1 || recovery_failed=yes
    [ "$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' -- "${authelia_container}" 2>/dev/null)" = true ] || recovery_failed=yes
  fi
  [ "${recovery_failed}" = no ] || exit 90
  exit "${rc}"
}
trap recover EXIT

if [ "${relay_was_running}" != true ]; then
  docker start mail_relay >/dev/null
fi
docker exec --env LC_ALL=C mail_relay postqueue -p 2>/dev/null | grep -Fq 'Mail queue is empty'

if [ "${authelia_was_running}" = true ]; then
  docker stop -- "${authelia_container}" >/dev/null
fi
docker exec --env LC_ALL=C mail_relay postqueue -p 2>/dev/null | grep -Fq 'Mail queue is empty'

docker compose -f {{ authelia_docker_compose_file | quote }} --profile mail-relay up --detach --force-recreate{% if easy_ha_proxy_offline_restore | default(false) | bool %} --pull never{% endif %} mail_relay >/dev/null
spool_name="$(docker inspect --format '{{ '{{' }}range .Mounts{{ '}}' }}{{ '{{' }}if eq .Destination "/var/spool/postfix"{{ '}}' }}{{ '{{' }}.Name{{ '}}' }}{{ '{{' }}end{{ '}}' }}{{ '{{' }}end{{ '}}' }}' mail_relay)"
[ "${spool_name}" = easy-ha-proxy-mail-relay-spool ]

ready=no
for _attempt in $(seq 1 60); do
  running="$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' mail_relay 2>/dev/null || true)"
  health="$(docker inspect --format '{{ '{{' }}if .State.Health{{ '}}' }}{{ '{{' }}.State.Health.Status{{ '}}' }}{{ '{{' }}else{{ '}}' }}none{{ '{{' }}end{{ '}}' }}' mail_relay 2>/dev/null || true)"
  if [ "${running}" = true ] && { [ "${health}" = healthy ] || [ "${health}" = none ]; }; then
    ready=yes
    break
  fi
  sleep 1
done
[ "${ready}" = yes ]

if [ "${authelia_was_running}" = true ]; then
  docker start -- "${authelia_container}" >/dev/null
  [ "$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' -- "${authelia_container}")" = true ]
fi
if [ "${relay_was_running}" != true ] && [ "{{ ((mail_notify_enabled | default(false) | bool) or (mail_relay_server | default(false) | bool)) | ternary('true', 'false') }}" != true ]; then
  docker stop mail_relay >/dev/null
fi

migrated=yes
trap - EXIT
echo migrated
`
