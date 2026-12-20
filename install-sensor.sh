#!/usr/bin/env bash
# Moneypot · Linux / rootful Docker Engine
set +x
set -euo pipefail
umask 077
export LC_ALL=C

die() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'HELP'
sudo ./install-sensor.sh
sudo ./install-sensor.sh --hive https://hive.example.org --token-file /secure/token
    [--proxy-file /secure/proxy] [--ca /secure/ca.pem] [--bind 127.0.0.1] [--no-start]

Ohne --token-file fragt das Skript interaktiv nach Token und Proxy-URL.
Mit --token-file bedeutet ein fehlendes --proxy-file direkte Verbindung.
Bei erneuter Installation alle Angaben wiederholen, inklusive Proxy und CA.
--bind setzt die lokale IPv4-Adresse für die fünf Köderports.
Nur Loopback oder private IPv4-Adressen im isolierten internen Netz verwenden.
HELP
}

hive='' token_file='' proxy_file='' ca='' proxy='' bind=127.0.0.1 start=yes
while (($#)); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --no-start) start=no; shift; continue ;;
    --hive|--token-file|--proxy-file|--ca|--bind)
      [[ -n ${2:-} ]] || die 'Wert fehlt. Siehe --help.' ;;
    *) die 'Unbekannte Option. Siehe --help.' ;;
  esac
  case $1 in
    --hive) hive=$2 ;;
    --token-file) token_file=$2 ;;
    --proxy-file) proxy_file=$2 ;;
    --ca) ca=$2 ;;
    --bind) bind=$2 ;;
  esac
  shift 2
done

if [[ ! $hive ]]; then
  [[ -t 0 ]] || die 'Bitte --hive angeben.'
  read -rp 'Hive-Adresse (https://…): ' hive
fi
hive=${hive%/}
[[ $hive =~ ^https://([A-Za-z0-9][A-Za-z0-9.-]*|\[[a-fA-F0-9:]+\])(:[1-9][0-9]{0,4})?$ ]] ||
  die 'HTTPS-Adresse ohne Benutzer, Pfad, Query oder Fragment erforderlich.'
[[ ! ${BASH_REMATCH[2]} || ${BASH_REMATCH[2]#:} -le 65535 ]] || die 'Ungültiger Hive-Port.'
[[ $bind =~ ^([1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || die 'Bitte eine einzelne IPv4-Adresse angeben.'
IFS=. read -ra octets <<<"$bind"
for octet in "${octets[@]}"; do (( octet <= 255 )) || die 'IPv4-Adresse ungültig.'; done
case "$bind" in
  127.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*) ;;
  *) die 'Nur Loopback oder private IPv4-Adressen (RFC 1918) erlaubt.' ;;
esac

if [[ $token_file ]]; then
  [[ -f $token_file && -r $token_file ]] || die 'Token-Datei fehlt.'
  token=$(<"$token_file")
else
  [[ -t 0 ]] || die 'Bitte --token-file angeben.'
  read -rsp 'Sensor-Key (verdeckt): ' token
  printf '\n'
fi
[[ $token =~ ^mp_[a-zA-Z0-9_-]{43}$ ]] || die 'Sensor-Key hat ein ungültiges Format.'
if [[ $proxy_file ]]; then
  [[ -f $proxy_file && -r $proxy_file ]] || die 'Proxy-Datei fehlt.'
  proxy=$(<"$proxy_file")
  [[ $proxy ]] || die 'Proxy-Datei leer. Kein Rückfall auf direkte Verbindung.'
elif [[ ! $token_file ]]; then
  read -rsp 'Proxy-URL (verdeckt, leer für direkt): ' proxy
  printf '\n'
fi
if [[ $proxy ]]; then
  [[ $proxy =~ ^https?://[^[:space:]/?#]+/?$ ]] || die 'Proxy-URL ungültig. Sonderzeichen in Zugangsdaten URL-kodieren.'
fi
if [[ ! $ca && ! $token_file ]]; then
  read -rp 'Eigene CA (PEM-Pfad, optional): ' ca
fi
if [[ $ca ]]; then
  if [[ ! -r $ca || ! -f $ca ]] || ! grep -q '^-----BEGIN CERTIFICATE-----' -- "$ca" ||
     grep -q 'PRIVATE KEY' -- "$ca"; then
    die 'PEM-Zertifikat ohne private Schlüssel erforderlich.'
  fi
fi

[[ $(uname -s) == Linux && $EUID == 0 ]] || die 'Bitte mit sudo auf einem Linux-Sensor ausführen.'
docker compose version >/dev/null
engine=$(docker version --format '{{.Server.Version}}')
[[ $engine =~ ^([0-9]+)\. && ${BASH_REMATCH[1]} -ge 28 ]] || die 'Docker Engine ab 28 erforderlich.'
security=$(docker info --format '{{json .SecurityOptions}}')
[[ $security != *rootless* && $security != *userns* ]] || die 'Der Installer benötigt Docker ohne UID-Umsetzung.'

cfg=/etc/moneypot-sensor
state=/var/lib/moneypot-sensor
install -d -m 0700 "$cfg" "$state"
exec 9>"$cfg/setup.lock"
flock -n 9 || die 'Eine andere Sensorinstallation läuft.'
install -d -m 0750 -o 999 -g 999 "$state/cowrie"
install -d -m 0750 -o 10002 -g 10002 "$state/opencanary"
install -d -m 0700 -o 10001 -g 10001 "$state/queue"
stage=$(mktemp -d "$cfg/setup.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
install -d -m 0750 -g 10001 "$stage/secrets"

write_secret() {
  printf '%s\n' "$2" >"$stage/secrets/$1"
  chgrp 10001 "$stage/secrets/$1"
  chmod 0440 "$stage/secrets/$1"
}
write_secret sensor_token "$token"
unset token
proxy_path='' ca_path=''
if [[ $proxy ]]; then
  write_secret proxy_url "$proxy"
  unset proxy
  proxy_path=/run/secrets/proxy_url
fi
if [[ $ca ]]; then
  install -m 0440 -g 10001 -- "$ca" "$stage/secrets/ca.pem"
  ca_path=/run/secrets/ca.pem
fi
printf 'MP_HIVE_URL=%s\nMP_BIND=%s\nMP_PROXY_FILE=%s\nMP_CA_FILE=%s\n' \
  "$hive" "$bind" "$proxy_path" "$ca_path" >"$stage/sensor.env"
unset MP_HIVE_URL MP_BIND MP_PROXY_FILE MP_CA_FILE
cd -- "$(dirname -- "$0")"
# Cowrie silently falls back to its bundled login policy if userdb.txt is missing.
# The images run as unprivileged users and need to read these non-secret files.
for config in decoys/cowrie/userdb.txt decoys/cowrie/cowrie.cfg decoys/opencanary.conf decoys/cowrie_output.py decoys/canary_output.py decoys/check_listener.py; do
  if [[ ! -f $config || -L $config || ! -s $config ]] || ! (( 8#$(stat -c %a "$config") & 4 )); then
    die "$config fehlt oder ist nicht für die Container lesbar (0644)."
  fi
done
(( 8#$(stat -c %a decoys/cowrie) & 1 )) ||
  die 'Köderkonfiguration für Container nicht zugänglich (decoys/cowrie 0755).'
compose=(docker compose --env-file "$stage/sensor.env" -f sensor.compose.yaml)
"${compose[@]}" config --quiet
if [[ $start == yes ]]; then
  "${compose[@]}" pull --policy missing cowrie opencanary
  "${compose[@]}" build sensor
fi

# Swap only after validation. A running sensor still sees the old bind mount.
if [[ -d $cfg/secrets ]]; then mv "$cfg/secrets" "$stage/previous"; fi
mv "$stage/secrets" "$cfg/secrets"
mv "$stage/sensor.env" "$cfg/sensor.env"
if [[ $start == yes ]]; then
  docker compose --env-file "$cfg/sensor.env" -f sensor.compose.yaml up -d --force-recreate --no-build --wait --wait-timeout 90
  printf 'Sensor gestartet. Köder an %s. Heartbeat und Testereignis im Hive prüfen.\n' "$bind"
else
  printf 'Konfiguration gespeichert. Laufende Container erst nach --force-recreate aktualisiert.\n'
fi
