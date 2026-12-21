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
    [--client-cert /secure/sensor.pem --client-key /secure/sensor.key]
    [--profile dedicated|high] [--move-ssh --management-ip IP [--management-port 64295]]
    [--windows] [--zeek --canary-domains lure.example.org,other.example.org] [--suricata]

Ohne --token-file fragt das Skript interaktiv nach Token und Proxy-URL.
Mit --token-file bedeutet ein fehlendes --proxy-file direkte Verbindung.
Bei erneuter Installation alle Angaben wiederholen, inklusive Proxy und CA.
Für mTLS beide PEM-Dateien angeben (privater Schlüssel ohne Passphrase).
Optionale Importe lesen ausschließlich dedizierte JSONL-Exporte gemäß docs/honeypots.md.
--bind setzt die lokale IPv4-Adresse für die fünf Köderports.
Nur Loopback oder private IPv4-Adressen im isolierten internen Netz verwenden.
Neuinstallation: dedicated (22, 23, 80). high behält 2222, 2223 und 8080.
Bei Updates ohne --profile bleiben die bisherigen Ports erhalten.
Nur --move-ssh ändert OpenSSH einmalig auf einem dedizierten Linux-Sensor.
Zweite SSH-Anmeldung und Konsolenzugriff erforderlich. Siehe docs/honeypots.md.
HELP
}

hive='' token_file='' proxy_file='' ca='' proxy='' bind=127.0.0.1 start=yes
profile='' move_ssh='' management_ip='' management_port=''
windows='' zeek='' suricata='' domains='' client_cert='' client_key=''
while (($#)); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --no-start) start=no; shift; continue ;;
    --move-ssh) move_ssh=1; shift; continue ;;
    --windows) windows=1; shift; continue ;;
    --zeek) zeek=1; shift; continue ;;
    --suricata) suricata=1; shift; continue ;;
    --profile|--management-ip|--management-port|--hive|--token-file|--proxy-file|--ca|--bind|--canary-domains|--client-cert|--client-key)
      [[ -n ${2:-} ]] || die 'Wert fehlt. Siehe --help.' ;;
    *) die 'Unbekannte Option. Siehe --help.' ;;
  esac
  case $1 in
    --profile) profile=$2 ;;
    --management-ip) management_ip=$2 ;;
    --management-port) management_port=$2 ;;
    --hive) hive=$2 ;;
    --token-file) token_file=$2 ;;
    --proxy-file) proxy_file=$2 ;;
    --ca) ca=$2 ;;
    --bind) bind=$2 ;;
    --canary-domains) domains=$2 ;;
    --client-cert) client_cert=$2 ;;
    --client-key) client_key=$2 ;;
  esac
  shift 2
done

case "$profile" in ''|high|dedicated) ;; *) die 'Unbekanntes Portprofil.' ;; esac
if [[ $move_ssh ]]; then
  [[ $start == yes && $profile != high && $management_ip ]] ||
    die '--move-ssh erfordert dedicated, --management-ip und einen interaktiven Start.'
  profile=dedicated
  management_port=${management_port:-64295}
  [[ $management_port =~ ^[1-9][0-9]{0,4}$ ]] || die 'Ungültiger SSH-Verwaltungsport.'
  (( (management_port >= 1024 && management_port <= 65535 && management_port != 3306 && management_port != 6379) ||
       management_port == 22 )) || die 'Ungültiger SSH-Verwaltungsport.'
  [[ $management_port != 22 || $management_ip != "$bind" ]] || die 'Port 22 benötigt eine separate Verwaltungs-IP.'
elif [[ $management_ip || $management_port ]]; then
  die 'Verwaltungsoptionen erfordern --move-ssh.'
fi

if [[ $client_cert || $client_key ]]; then
  [[ -f $client_cert && -r $client_cert && -f $client_key && -r $client_key ]] ||
    die 'Für mTLS --client-cert und --client-key zusammen als lesbare Dateien angeben.'
  command -v openssl >/dev/null || die 'Zur Prüfung des mTLS-Schlüsselpaars ist OpenSSL erforderlich.'
fi

if [[ $zeek || $domains ]]; then
  [[ $zeek && $domains ]] || die '--zeek und --canary-domains zusammen angeben.'
  [[ $domains =~ ^[a-zA-Z0-9_.,-]+$ && $domains != *, ]] ||
    die 'Nur exakte DNS-Namen ohne Wildcards oder Leerzeichen angeben.'
  IFS=, read -ra names <<<"$domains"
  (( ${#names[@]} <= 128 )) || die 'Maximal 128 DNS-Namen angeben.'
  domains=''
  for name in "${names[@]}"; do
    name=${name%.}
    [[ ${#name} -le 253 && $name =~ ^([a-zA-Z0-9_-]{1,63}\.)+[a-zA-Z0-9_-]{1,63}$ ]] ||
      die 'Vollständige DNS-Namen durch Kommas trennen.'
    domains+="${domains:+,}$name"
  done
  domains=$(printf '%s' "$domains" | tr '[:upper:]' '[:lower:]')
fi

if [[ ! $hive ]]; then
  [[ -t 0 ]] || die 'Bitte --hive angeben.'
  read -rp 'Hive-Adresse (https://…): ' hive
fi
hive=${hive%/}
[[ $hive =~ ^https://([A-Za-z0-9][A-Za-z0-9.-]*|\[[a-fA-F0-9:]+\])(:[1-9][0-9]{0,4})?$ ]] ||
  die 'HTTPS-Adresse ohne Benutzer, Pfad, Query oder Fragment erforderlich.'
[[ ! ${BASH_REMATCH[2]} || ${BASH_REMATCH[2]#:} -le 65535 ]] || die 'Ungültiger Hive-Port.'
validate_ip() (
  local addr=$1
  [[ $addr =~ ^([1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || die 'Bitte eine einzelne IPv4-Adresse angeben.'
  IFS=. read -ra octets <<<"$addr"
  for octet in "${octets[@]}"; do (( octet <= 255 )) || die 'IPv4-Adresse ungültig.'; done
  case "$addr" in
    127.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*) ;;
    *) die 'Nur Loopback oder private IPv4-Adressen (RFC 1918) erlaubt.' ;;
  esac
)
validate_ip "$bind"
if [[ $move_ssh ]]; then
  validate_ip "$management_ip"
  [[ $management_ip != 127.* ]] || die 'Private Verwaltungs-IP erforderlich.'
  [[ -t 0 ]] || die 'SSH-Umstellung nur interaktiv möglich.'
fi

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
if [[ $move_ssh ]]; then
  [[ -z ${DOCKER_HOST:-} && $(docker context inspect --format '{{.Endpoints.docker.Host}}') == unix:///var/run/docker.sock ]] ||
    die 'Für die SSH-Umstellung ist die lokale Docker Engine am Standardsocket erforderlich.'
fi
engine=$(docker version --format '{{.Server.Version}}')
[[ $engine =~ ^([0-9]+)\. && ${BASH_REMATCH[1]} -ge 28 ]] || die 'Docker Engine ab 28 erforderlich.'
security=$(docker info --format '{{json .SecurityOptions}}')
[[ $security != *rootless* && $security != *userns* ]] || die 'Der Installer benötigt Docker ohne UID-Umsetzung.'

cfg=/etc/moneypot-sensor
state=/var/lib/moneypot-sensor
[[ ! -L $state && ! -L $cfg ]] || die 'Die Installationsverzeichnisse dürfen keine Links sein.'
install -d -m 0700 "$cfg" "$state"
exec 9>"$cfg/setup.lock"
flock -n 9 || die 'Eine andere Sensorinstallation läuft.'
for pending in "$cfg"/moneypot-ssh-*/pending; do
  [[ ! -e $pending ]] || die 'Eine frühere SSH-Umstellung ist noch offen. Sicherung und Rücknahme prüfen.'
done
if [[ ! $profile ]]; then
  profile=dedicated
  if [[ -f $cfg/sensor.env ]] && ! grep -qx MP_SSH_PORT=22 "$cfg/sensor.env"; then
    profile=high
  fi
fi
ssh_port=22 telnet_port=23 http_port=80
if [[ $profile == high ]]; then ssh_port=2222 telnet_port=2223 http_port=8080; fi
install -d -m 0750 -o 999 -g 999 "$state/cowrie"
install -d -m 0750 -o 10002 -g 10002 "$state/opencanary"
install -d -m 0700 -o 10001 -g 10001 "$state/queue"

# Only fixed, root-controlled export directories may reach the forwarder.
# Mount directories rather than individual inodes so file rotation is visible.
prepare_import() (
  local dir="$state/imports/$1" filename="$2" entry
  [[ ! -L $state/imports && ! -L $dir ]] || die 'Importverzeichnisse dürfen keine Links sein.'
  install -d -m 0700 "$state/imports"
  install -d -m 0750 -o 0 -g 10001 "$dir"
  shopt -s nullglob dotglob
  for entry in "$dir"/*; do
    [[ $entry == "$dir/$filename" && -f $entry && ! -L $entry && $(stat -c %h "$entry") == 1 ]] ||
      die "Nur die reguläre Datei $filename ist im Importverzeichnis $dir zulässig."
  done
  if [[ ! -e $dir/$filename ]]; then
    printf 'Import wartet auf %s/%s (Gruppe 10001, Modus 0640).\n' "$dir" "$filename"
  fi
)
if [[ $windows ]]; then prepare_import windows events.jsonl; fi
if [[ $zeek ]]; then prepare_import zeek dns.jsonl; fi
if [[ $suricata ]]; then prepare_import suricata eve.jsonl; fi

stage=$(mktemp -d "$cfg/setup.XXXXXXXX")
migration=''
cleanup() {
  if [[ $migration && -f $migration/pending ]]; then
    python3 -I scripts/sensor_ports.py rollback "$migration" ||
      printf 'SSH-Rücknahme prüfen. Sicherung in %s\n' "$migration" >&2
  fi
  rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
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
mtls=''
if [[ $client_cert ]]; then
  cert="$stage/secrets/client_cert.pem"
  key="$stage/secrets/client_key.pem"
  install -m 0440 -g 10001 -- "$client_cert" "$cert"
  install -m 0440 -g 10001 -- "$client_key" "$key"
  if grep -q 'PRIVATE KEY' "$cert" || grep -q 'ENCRYPTED' "$key" ||
     ! grep -Eq '^-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----' "$key" ||
     ! openssl x509 -in "$cert" -checkend 0 -noout >/dev/null 2>&1 ||
     ! cert_pub=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null) ||
     ! key_pub=$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null) ||
     [[ ! $cert_pub || $cert_pub != "$key_pub" ]]; then
    die 'mTLS benötigt ein gültiges PEM-Zertifikat und den passenden unverschlüsselten PEM-Schlüssel.'
  fi
  mtls=1
fi
printf 'MP_HIVE_URL=%s\nMP_BIND=%s\nMP_PROXY_FILE=%s\nMP_CA_FILE=%s\n' \
  "$hive" "$bind" "$proxy_path" "$ca_path" >"$stage/sensor.env"
printf 'MP_MTLS=%s\nMP_IMPORT_WINDOWS=%s\nMP_IMPORT_ZEEK=%s\nMP_IMPORT_SURICATA=%s\nMP_CANARY_DOMAINS=%s\n' \
  "$mtls" "$windows" "$zeek" "$suricata" "$domains" >>"$stage/sensor.env"
printf 'MP_SSH_PORT=%s\nMP_TELNET_PORT=%s\nMP_HTTP_PORT=%s\n' \
  "$ssh_port" "$telnet_port" "$http_port" >>"$stage/sensor.env"
unset MP_SSH_PORT MP_TELNET_PORT MP_HTTP_PORT COMPOSE_PROJECT_NAME
unset MP_HIVE_URL MP_BIND MP_PROXY_FILE MP_CA_FILE
unset MP_MTLS MP_IMPORT_WINDOWS MP_IMPORT_ZEEK MP_IMPORT_SURICATA MP_CANARY_DOMAINS
cd -- "$(dirname -- "$0")"
# Cowrie silently falls back to its bundled login policy if userdb.txt is missing.
# The images run as unprivileged users and need to read these non-secret files.
for config in decoys/seccomp.json decoys/cowrie/userdb.txt decoys/cowrie/cowrie.cfg decoys/opencanary.conf decoys/cowrie_output.py decoys/canary_output.py decoys/check_listener.py; do
  if [[ ! -f $config || -L $config || ! -s $config ]] || ! (( 8#$(stat -c %a "$config") & 4 )); then
    die "$config fehlt oder ist nicht für die Container lesbar (0644)."
  fi
done
(( 8#$(stat -c %a decoys/cowrie) & 1 )) ||
  die 'Köderkonfiguration für Container nicht zugänglich (decoys/cowrie 0755).'
compose=(docker compose --env-file "$stage/sensor.env" -f sensor.compose.yaml)
"${compose[@]}" config --quiet
if [[ $start == yes ]]; then
  ports=("$telnet_port" "$http_port" 3306 6379)
  if [[ ! $move_ssh ]]; then ports+=("$ssh_port"); fi
  command -v python3 >/dev/null || die 'Python 3 für die Portprüfung erforderlich.'
  python3 -I scripts/sensor_ports.py check "$bind" "${ports[@]}"
  "${compose[@]}" pull --policy missing cowrie opencanary
  "${compose[@]}" build sensor
  if [[ $move_ssh ]]; then
    migration="$cfg/moneypot-ssh-${stage##*.}"
    python3 -I scripts/sensor_ports.py move "$migration" "$bind" "$management_ip" "$management_port"
  fi
fi

# Swap only after validation. A running sensor still sees the old bind mount.
if [[ -d $cfg/secrets ]]; then mv "$cfg/secrets" "$stage/previous"; fi
mv "$stage/secrets" "$cfg/secrets"
mv "$stage/sensor.env" "$cfg/sensor.env"
if [[ $start == yes ]]; then
  docker compose --env-file "$cfg/sensor.env" -f sensor.compose.yaml up -d --force-recreate --no-build --wait --wait-timeout 90
  if [[ $migration ]]; then python3 -I scripts/sensor_ports.py commit "$migration"; fi
  printf 'Profil %s · SSH %s · Telnet %s · HTTP %s · MySQL 3306 · Redis 6379\n' "$profile" "$ssh_port" "$telnet_port" "$http_port"
  printf 'Sensor gestartet. Köder an %s. Heartbeat und Testereignis im Hive prüfen.\n' "$bind"
else
  printf 'Konfiguration gespeichert. Laufende Container erst nach --force-recreate aktualisiert.\n'
fi
