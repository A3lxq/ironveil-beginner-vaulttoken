#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Vault-Vouch-3!"  # fixed/narrative -- same value vaulttokend's ADMIN command leaks, discoverable only via the ECB cut-and-paste forgery

echo "[*] Initializing Ironveil Systems VaultToken service..."

# --- Binary-patch flag 2 into the compiled vaulttokend, now that -------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/vaulttokend", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/vaulttokend", "wb") as f:
    f.write(data)
PYEOF
chmod 755 /opt/vaulttokend

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_vaulttoken &>/dev/null; then
    useradd -m -s /bin/bash svc_vaulttoken
fi
echo "svc_vaulttoken:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_vaulttoken's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_vaulttoken"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Rotate the ops credential vaulttokend's ADMIN command hands out --
  it's the same one this account logs in with.
- IT gave me passwordless sudo on 'python3' ages ago so I can run the
  housekeeping scripts without bugging ops for root. Never got around
  to asking for anything narrower.

Flag 7: $(flag 7)
EOF
chown -R svc_vaulttoken:svc_vaulttoken "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'python3' GTFOBins trick before -
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/vaulttoken_ops.log
[ops] token format review still pending change-control approval
[ops] svc_vaulttoken password unchanged since provisioning

Flag 8: $(flag 8)
EOF
chown root:root /var/log/vaulttoken_ops.log
chmod 600 /var/log/vaulttoken_ops.log

# --- sudoers: svc_vaulttoken may run 'python3' as root, no password ----
cat << 'EOF' > /etc/sudoers.d/svc_vaulttoken
svc_vaulttoken ALL=(ALL) NOPASSWD: /usr/bin/python3
EOF
chmod 440 /etc/sudoers.d/svc_vaulttoken

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
VaultToken was flagged for the proprietary-crypto review the moment
Wren's engagement started. Nobody got to it before you did.

Flag 9: $(flag 9)
EOF
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

service ssh start
exec /opt/vaulttokend
