# Use only build-host tools. No emulation is needed to assemble target images.
FROM --platform=$BUILDPLATFORM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS stage
ARG TARGETARCH
ARG TARGETVARIANT
COPY Cargo.toml Cargo.lock install.sh LICENSE /source/
WORKDIR /source
RUN --mount=type=bind,source=bin,target=/input \
    set -eu; \
    case "$TARGETARCH/$TARGETVARIANT" in \
        amd64/*) arch=x86_64 ;; \
        arm64/*) arch=aarch64 ;; \
        arm/v7) arch=armv7 ;; \
        *) exit 1 ;; \
    esac; \
    archive=$(sed -n "s/^ *linux-$arch) archive=\([^;]*\);.*/\1/p" install.sh); \
    checksum=$(sed -n "s/^ *linux-$arch) .* expected=\([0-9a-f]*\) .*/\1/p" install.sh); \
    test "${#checksum}" = 64; \
    echo "$checksum  /input/$archive" | sha256sum -c -; \
    dir=/rootfs/usr/share/doc/proxywatch; \
    install -d -m 0755 "$dir" /rootfs/usr/local/bin; \
    install -d -o 65532 -g 65532 -m 0700 /rootfs/var/lib/proxywatch; \
    install -Dm644 /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt; \
    install -m755 "/input/proxywatch-$arch" /rootfs/usr/local/bin/proxywatch; \
    unzip -p "/input/$archive" xray > /rootfs/usr/local/bin/xray; \
    chmod 755 /rootfs/usr/local/bin/xray; \
    unzip -p "/input/$archive" LICENSE > "$dir/Xray-LICENSE"; \
    test -s "$dir/Xray-LICENSE"; \
    version=$(sed -n 's/^xray_version=//p' install.sh); \
    echo "https://github.com/XTLS/Xray-core/tree/v$version" > "$dir/Xray-SOURCE"; \
    install -m644 LICENSE "$dir/LICENSE"; \
    sha256sum -c /input/THIRD-PARTY-LICENSES/cargo-inputs.sha256; \
    cd /input/THIRD-PARTY-LICENSES; \
    sha256sum -cs SHA256SUMS; \
    cp -R . "$dir/THIRD-PARTY-LICENSES"

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/nahashed/proxywatch" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND MPL-2.0"
COPY --from=stage /rootfs/ /
ENV PROXYWATCH_CONTAINER=1 XDG_CONFIG_HOME=/var/lib HOME=/var/lib/proxywatch TMPDIR=/var/lib/proxywatch
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/proxywatch"]
CMD ["run"]
