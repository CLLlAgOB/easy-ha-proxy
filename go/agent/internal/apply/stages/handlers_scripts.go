package stages

// The cert handlers' PEM assembly scripts, word for word (templated like
// the handler tasks, with lineage and dest as their loop variables).
const (
	// The operator's own certificate, uploaded or issued from the internal CA,
	// is held while the PEM is the one haproxy-certd marked. A new
	// <name>-ecdsa.pem or <name>-rsa.pem would be served before the one held
	// or paused as <name>.pem; a pair already in service keeps renewing.
	pemOwn = `held=("$dest")
[ -f "$dest" ] || held+=("${dest%-ecdsa.pem}.pem" "${dest%-rsa.pem}.pem")
for own in "${held[@]}"; do
  name="$(basename "$own" .pem)"
  if [ ! -f "$own" ] && [ -f "$available/.site-paused/$name.pem" ]; then
    echo "Held: $name is paused; not deploying it" >&2
    exit 0
  fi
  mark="$available/$name/.own-certificate"
  if [ -s "$mark" ] && [ -f "$own" ] && [ "$(sha256sum < "$own")" = "$(cat "$mark")  -" ]; then
    echo "Held: $own is not from Let's Encrypt; not replacing it" >&2
    exit 0
  fi
done
`

	pemExplicit = `set -euo pipefail
umask 077
lineage={{ lineage | quote }}
dest={{ dest | quote }}
available={{ (haproxy_certs_available_dir | default('/etc/haproxy/certs-available')) | quote }}
certs_dir="$(realpath -m -- {{ (haproxy_certs_dir | default('/etc/haproxy/certs')) | quote }})"

# cert_path comes from websites.yml, which the panel writes; this runs as
# root, so it may only name a .pem file in the HAProxy certificate directory.
case "$(realpath -m -- "$dest")" in
  "$certs_dir"/*.pem) ;;
  *) echo "Skip $lineage: $dest is not a .pem file in $certs_dir" >&2; exit 0 ;;
esac
# What an interrupted run of an older release left; HAProxy refuses to load it.
rm -f -- "$dest".tmp.[0-9]*

full="/etc/letsencrypt/live/$lineage/fullchain.pem"
key="/etc/letsencrypt/live/$lineage/privkey.pem"

# If the certificate has not been issued yet, just skip it;
# NO temporary file is created
if [ ! -r "$full" ] || [ ! -r "$key" ]; then
  echo "Skip $lineage: certificate files not ready" >&2
  exit 0
fi

# A name the operator put on a standby certificate is held there until
# they hand it back. Without this, a config apply would undo the switch
# silently -- and this handler runs on far more than renewals.
stem="$(basename "$dest" .pem)"
if [ ! -f "$dest" ] && [ -f "$available/.site-paused/$stem.pem" ]; then
  echo "Held: $stem is paused; not deploying it"
  exit 0
fi
pin="$available/$stem/.pinned"
if [ -s "$pin" ]; then
  echo "Held: $stem is on a standby certificate ($(cat "$pin")); not replacing it" >&2
  exit 0
fi
` + pemOwn + `
# HAProxy loads every file in this directory whose name does not start with a dot.
tmp="$(mktemp -- "$certs_dir/.pem.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
cat "$full" "$key" > "$tmp"
if [ -f "$dest" ] && cmp -s "$tmp" "$dest" \
    && [ "$(stat -c '%a %U:%G' "$dest")" = "600 root:root" ]; then
  exit 0
fi
chown root:root "$tmp"
chmod 0600 "$tmp"
mv -f "$tmp" "$dest"
echo "PEM written: $dest"
`

	pemSingle = `set -euo pipefail
umask 077
lineage={{ lineage | quote }}
dest={{ dest | quote }}
available={{ (haproxy_certs_available_dir | default('/etc/haproxy/certs-available')) | quote }}
certs_dir="$(realpath -m -- {{ (haproxy_certs_dir | default('/etc/haproxy/certs')) | quote }})"

# cert_path comes from websites.yml, which the panel writes; this runs as
# root, so it may only name a .pem file in the HAProxy certificate directory.
case "$(realpath -m -- "$dest")" in
  "$certs_dir"/*.pem) ;;
  *) echo "Skip $lineage: $dest is not a .pem file in $certs_dir" >&2; exit 0 ;;
esac
# What an interrupted run of an older release left; HAProxy refuses to load it.
rm -f -- "$dest".tmp.[0-9]*

full="/etc/letsencrypt/live/$lineage/fullchain.pem"
key="/etc/letsencrypt/live/$lineage/privkey.pem"

if [ ! -r "$full" ] || [ ! -r "$key" ]; then
  echo "Skip $lineage: certificate files not ready" >&2
  exit 0
fi

# A name the operator put on a standby certificate is held there until
# they hand it back. Without this, a config apply would undo the switch
# silently -- and this handler runs on far more than renewals.
stem="$(basename "$dest" .pem)"
if [ ! -f "$dest" ] && [ -f "$available/.site-paused/$stem.pem" ]; then
  echo "Held: $stem is paused; not deploying it"
  exit 0
fi
pin="$available/$stem/.pinned"
if [ -s "$pin" ]; then
  echo "Held: $stem is on a standby certificate ($(cat "$pin")); not replacing it" >&2
  exit 0
fi
` + pemOwn + `
# HAProxy loads every file in this directory whose name does not start with a dot.
tmp="$(mktemp -- "$certs_dir/.pem.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
cat "$full" "$key" > "$tmp"
if [ -f "$dest" ] && cmp -s "$tmp" "$dest" \
    && [ "$(stat -c '%a %U:%G' "$dest")" = "600 root:root" ]; then
  exit 0
fi
chown root:root "$tmp"
chmod 0600 "$tmp"
mv -f "$tmp" "$dest"
echo "PEM written: $dest"
`
)
