# OpenSSH server used by rossh's integration tests.
#
# The container is configured when it starts, from environment variables
# (the build arguments of the same names provide defaults):
#   AUTHORIZED_KEYS  exact contents of /home/alice/.ssh/authorized_keys
#   SFTP             "on" (default) or "off" to drop the sftp subsystem
#   NOISY_PROFILE    "1" to make alice's shell print a banner on login
FROM alpine:3.22

ARG AUTHORIZED_KEYS=""
ARG SFTP=on
ARG NOISY_PROFILE=0
ENV AUTHORIZED_KEYS=$AUTHORIZED_KEYS \
    SFTP=$SFTP \
    NOISY_PROFILE=$NOISY_PROFILE

RUN apk add --no-cache openssh-server bash \
 && adduser -D -s /bin/bash alice \
 && echo 'alice:*' | chpasswd -e \
 && rm -f /etc/ssh/ssh_host_*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
