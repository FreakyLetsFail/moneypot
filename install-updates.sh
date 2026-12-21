#!/usr/bin/env bash
# Register one already installed, healthy stack. No changes to sshd or host packages.
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
[[ $# == 1 && ( $1 == hive || $1 == sensor ) ]] || {
  echo 'sudo ./install-updates.sh hive|sensor' >&2
  exit 2
}
role=$1
[[ $(uname -s) == Linux && $EUID == 0 ]] || { echo 'Linux und sudo erforderlich.' >&2; exit 1; }
for cmd in docker systemctl gh curl /usr/bin/python3; do
  command -v "$cmd" >/dev/null || { echo "$cmd fehlt" >&2; exit 1; }
done
/usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo 'Python 3.10+ erforderlich.' >&2; exit 1; }
grep -q -- '--deny-self-hosted-runners' <<<"$(gh attestation verify --help)" || { echo 'GitHub CLI aktualisieren.' >&2; exit 1; }
[[ -z ${DOCKER_HOST:-} && $(docker context inspect --format '{{.Endpoints.docker.Host}}') == unix:///var/run/docker.sock ]] ||
  { echo 'Lokaler Docker-Standardsocket erforderlich.' >&2; exit 1; }
install -d -m 0700 /var/lib/moneypot-updates /etc/moneypot-updates /usr/local/lib/moneypot-updates
/usr/bin/python3 -I -B scripts/update.py "$role" register
install -m 0600 scripts/update.py "/usr/local/lib/moneypot-updates/$role.py"
install -m 0644 packaging/moneypot-update@.service packaging/moneypot-update@.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "moneypot-update@$role.timer"
systemctl list-timers "moneypot-update@$role.timer" --no-pager
