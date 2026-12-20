#!/usr/bin/env bash
# Run only in fresh Linux network, PID and mount namespaces. No host SSH/systemd access.
set -euo pipefail
[[ $$ == 1 && $EUID == 0 ]] || { echo 'Use sudo unshare --fork --mount --pid --mount-proc --net bash tests/ssh-migration.sh'; exit 1; }
[[ $(ip -o link show | wc -l) == 1 ]]
ip link set lo up
ip addr add 10.77.0.5/32 dev lo
ip addr add 10.77.0.6/32 dev lo
mount --make-rprivate /
mount -t tmpfs -o mode=0755 tmpfs /etc/ssh
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir /run/sshd /etc/ssh/sshd_config.d
work=$(mktemp -d /run/mptest.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cp scripts/sensor_ports.py "$work/"
cd "$work"
export PATH="$work:/usr/sbin:/usr/bin:/sbin:/bin"
ssh-keygen -q -t ed25519 -N '' -f host
ssh-keygen -q -t ed25519 -N '' -f client
cat > /etc/ssh/sshd_config <<EOF
Include /etc/ssh/sshd_config.d/*.conf
HostKey $work/host
PidFile $work/sshd.pid
AuthorizedKeysFile $work/client.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
PermitRootLogin prohibit-password
DisableForwarding yes
EOF
cat > systemctl <<'EOF'
#!/bin/bash
case "$1" in
  is-active) if [[ $2 == ssh.service ]]; then echo active; else echo inactive; fi ;;
  is-enabled) echo disabled ;;
  reload) kill -HUP "$(cat sshd.pid)" ;;
  stop) : ;;
  *) exit 2 ;;
esac
EOF
printf '#!/bin/sh\necho "$@" > timer.args\n' > systemd-run
printf '#!/bin/sh\nexit 0\n' > docker
chmod 700 systemctl systemd-run docker
/usr/sbin/sshd -E "$work/sshd.log"
if python3 -I sensor_ports.py check 10.77.0.5 22; then exit 1; fi
ssh -F /dev/null -i client -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/hosts" \
    -MNf -S "$work/control" root@10.77.0.5
ssh -F /dev/null -i client -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/hosts" \
    -MNf -S "$work/existing" root@10.77.0.6
for mode in rollback commit; do
  dir="$work/$mode"
  port=64295
  if [[ $mode == commit ]]; then port=22; fi
  printf 'JA\n' | script -qec "python3 -I sensor_ports.py move $dir 10.77.0.5 10.77.0.6 $port" /dev/null > "$mode.log" &
  child=$!
  for _ in {1..100}; do
    if grep -q 'zweiten Terminal' "$mode.log"; then break; fi
    sleep .1
  done
  cat "$mode.log"
  grep -q 'zweiten Terminal' "$mode.log"
  grep -q -- '--on-active=8min' timer.args
  if python3 -I "$dir/sensor_ports.py" confirm "$dir"; then exit 1; fi
  if ssh -F /dev/null -S "$work/existing" root@10.77.0.6 "python3 -I $dir/sensor_ports.py confirm $dir"; then exit 1; fi
  [[ ! -e $dir/verified ]]
  ssh -F /dev/null -i client -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/hosts" \
      -p "$port" root@10.77.0.6 "python3 -I $dir/sensor_ports.py confirm $dir" || { cat sshd.log; exit 1; }
  wait "$child" || { cat "$mode.log" sshd.log; exit 1; }
  python3 -I sensor_ports.py check 10.77.0.5 22
  ssh -F /dev/null -S "$work/control" -O check root@10.77.0.5
  python3 -I sensor_ports.py "$mode" "$dir"
  python3 -I sensor_ports.py rollback "$dir"
  sleep .5
  if [[ $mode == rollback ]]; then
    [[ -f $dir/reverted && ! -e /etc/ssh/sshd_config.d/00-moneypot.conf ]]
    if python3 -I sensor_ports.py check 10.77.0.5 22; then exit 1; fi
  else
    [[ -f $dir/committed ]]
    python3 -I sensor_ports.py check 10.77.0.5 22
    ss -Hltn | grep -F '10.77.0.6:22'
  fi
done
