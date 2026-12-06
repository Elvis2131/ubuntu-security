# Test image: a realistic Ubuntu 24.04 host with the packages the benchmark
# touches pre-installed, so integration tests run offline and fast.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        bats parallel shellcheck jq kmod procps iproute2 \
        openssh-server sudo cron at rsyslog ufw auditd audispd-plugins \
        libpam-pwquality libpam-modules libpam-runtime cracklib-runtime \
        apparmor apparmor-utils systemd-timesyncd aide aide-common \
        rsyslog-gnutls util-linux passwd login grub-common \
    && rm -rf /var/lib/apt/lists/* \
    && ssh-keygen -A

# Deliberately insecure starting state so remediation has work to do.
RUN useradd -m -s /bin/bash alice \
    && chmod 0755 /home/alice \
    && chmod 0644 /etc/crontab /etc/ssh/sshd_config \
    && printf 'Ubuntu \\n \\l\n' > /etc/issue \
    && printf 'PermitRootLogin yes\nMaxAuthTries 10\n' > /etc/ssh/sshd_config.d/10-insecure.conf \
    && touch /var/log/insecure.log && chmod 0666 /var/log/insecure.log

WORKDIR /opt/cis-harden
