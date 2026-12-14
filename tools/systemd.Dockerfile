FROM debian:bookworm-slim
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd-sysv dbus-user-session libpam-systemd util-linux unzip \
    && rm -rf /var/lib/apt/lists/* /etc/machine-id /var/lib/dbus/machine-id \
    && touch /etc/machine-id
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
