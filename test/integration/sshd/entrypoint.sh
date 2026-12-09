#!/bin/sh
set -eu

# Fresh host keys for every container, so each server has its own identity.
ssh-keygen -A >/dev/null

home=/home/alice
mkdir -p "$home/.ssh"
printf '%s' "$AUTHORIZED_KEYS" > "$home/.ssh/authorized_keys"
chmod 700 "$home/.ssh"
chmod 600 "$home/.ssh/authorized_keys"

noisy=no
if [ "$NOISY_PROFILE" = "1" ]; then
	# Print a banner from login shells and, through BASH_ENV, also before
	# every non-interactive command sshd runs with bash -c.
	echo 'echo "Welcome!"' > "$home/.profile"
	echo 'echo "Welcome!"' > "$home/.bashrc"
	echo "BASH_ENV=$home/.bashrc" > "$home/.ssh/environment"
	noisy=yes
fi
chown -R alice:alice "$home"

cat > /etc/ssh/sshd_config <<CONF
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
AllowTcpForwarding yes
PermitUserEnvironment $noisy
LogLevel VERBOSE
CONF
if [ "$SFTP" != "off" ]; then
	echo "Subsystem sftp internal-sftp" >> /etc/ssh/sshd_config
fi

exec /usr/sbin/sshd -D -e
