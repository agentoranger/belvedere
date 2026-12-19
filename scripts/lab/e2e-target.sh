#!/bin/sh
# Runs inside the second container of the end-to-end run, which acts as the
# destination an Administrator sends backups to: an SSH account that accepts
# a key, and an SMB share that requires SMB 3 with encryption. It is also the
# lab's ACME CA and DNS server.
#
#   e2e-target.sh PASSWORD     the SMB account's password
set -eu
password=$1

apk add --quiet openssh-sftp-server samba

# The account has no SSH password, only the key the kiosk shows. A locked
# account accepts no sign-in at all, so instead its password hash is set to
# a value that no password matches.
adduser -D -s /bin/sh backup
echo 'backup:*' | chpasswd -e 2>/dev/null
mkdir -p /home/backup/.ssh /home/backup/backups /srv/share/from-kiosk
chown -R backup:backup /home/backup /srv/share
chmod 700 /home/backup/.ssh

cat >/etc/samba/smb.conf <<'EOF'
[global]
  server role = standalone server
  server min protocol = SMB3
  server smb encrypt = required
  map to guest = never
  disable netbios = yes
  smb ports = 445
[kiosk]
  path = /srv/share
  valid users = backup
  read only = no
EOF
printf '%s\n%s\n' "$password" "$password" | smbpasswd -s -a backup >/dev/null
rc-service --quiet samba restart

# The ACME CA and the DNS the kiosk's certificates from Let's Encrypt are
# tested against: Pebble, Let's Encrypt's own test CA, and BIND, which serves
# the hostname's zone and the validation zone. The validation zone accepts
# updates signed with one TSIG key, for TXT records only; the hostname's zone
# only from this container, where the run adds the kiosk's address for
# HTTP-01. The CAA record names the lab's CA, which the kiosk checks before
# it orders. Nothing here reaches the internet.
apk add --quiet bind bind-tools pebble openssl curl
address=$(ip -4 -o addr show eth0 | awk '{ split($4, a, "/"); print a[1]; exit }')
mkdir -p /etc/pebble /var/bind/dyn
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=pebble \
  -addext "subjectAltName=IP:$address" -keyout /etc/pebble/key.pem -out /etc/pebble/cert.pem 2>/dev/null
# Every account needs an external account binding, as some CAs other than
# Let's Encrypt demand: its key identifier and MAC key are what the kiosk's
# root is given in eab.key. HTTP-01 is validated at port 80, where Caddy
# serves the challenge files.
hmac=$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n')
printf 'KID=kiosk-lab\nHMAC=%s\n' "$hmac" >/etc/pebble/eab.key
chmod 600 /etc/pebble/eab.key
cat >/etc/pebble/config.json <<EOF2
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "/etc/pebble/cert.pem", "privateKey": "/etc/pebble/key.pem",
  "httpPort": 80, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": true,
  "externalAccountMACKeys": {"kiosk-lab": "$hmac"}}}
EOF2
tsig-keygen -a hmac-sha256 acme >/etc/bind/acme.key
chown root:named /etc/bind/acme.key
chmod 640 /etc/bind/acme.key
cat >/etc/bind/named.conf <<'EOF2'
include "/etc/bind/acme.key";
options {
  directory "/var/bind";
  listen-on { any; };
  listen-on-v6 { none; };
  # Pebble, here, follows the challenge name's CNAME into the validation
  # zone only through a server that resolves for it, as Let's Encrypt's own
  # resolvers do; every other client gets authoritative answers only.
  recursion yes;
  allow-recursion { 127.0.0.1; };
  allow-query-cache { 127.0.0.1; };
  allow-query { any; };
};
zone "example.net" { type primary; file "/var/bind/dyn/example.net"; allow-update { 127.0.0.1; }; };
zone "acme.example.net" {
  type primary;
  file "/var/bind/dyn/acme.example.net";
  update-policy { grant acme zonesub TXT; };
};
EOF2
cat >/var/bind/dyn/example.net <<EOF2
\$TTL 60
@ SOA ns.example.net. hostmaster.example.net. 1 60 60 3600 60
@ NS ns.example.net.
ns A $address
acme NS ns.example.net.
kiosk CAA 0 issue "lab.example"
_acme-challenge.kiosk CNAME kiosk.example.net.acme.example.net.
EOF2
cat >/var/bind/dyn/acme.example.net <<'EOF2'
$TTL 60
@ SOA ns.example.net. hostmaster.example.net. 1 60 60 3600 60
@ NS ns.example.net.
EOF2
chown -R named:named /var/bind/dyn
rc-service --quiet named restart
# Pebble answers at once and never refuses a nonce on purpose, so the run
# does not wait for its built-in delays.
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 setsid pebble -config /etc/pebble/config.json -dnsserver 127.0.0.1:53 \
  >/var/log/pebble.log 2>&1 </dev/null &
for _ in $(seq 20); do
  curl --silent --insecure --max-time 2 https://127.0.0.1:15000/roots/0 >/etc/pebble/root.pem && break
  sleep 0.5
done
grep -q 'BEGIN CERTIFICATE' /etc/pebble/root.pem
