FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
RUN cargo build --locked --release -p azguard --bin azguard \
    && install -d -m 0700 /data

FROM scratch AS linux-binary
COPY --from=build /build/target/release/azguard /azguard

FROM mcr.microsoft.com/azurelinux/distroless/base:3.0@sha256:84b96d08965f8a5ecd638076e9dc2e3e11ba306b980a6ab8882dd8110b08170a AS runtime
LABEL org.opencontainers.image.source="https://github.com/monk-eee/azguard"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
LABEL io.fstop.language="rust"
LABEL io.fstop.os="distroless"
COPY LICENSE-MIT LICENSE-APACHE /licenses/
USER 65532:65532
EXPOSE 10050 10051
# Tests in other containers mint tokens at http://azguard:10051, so the admin listener shares
# --bind (azuniverse ADR-0018), even when the command is replaced. It needs a bearer token
# (ADR-0031): mount a private file and name it with AZGUARD_ADMIN_TOKEN_FILE. Without one,
# a new token is generated into a private temporary folder inside the container.
ENV AZGUARD_ADMIN_BIND=same
HEALTHCHECK --interval=2s --timeout=2s --retries=20 CMD ["/usr/local/bin/azguard", "status", "--ready"]
ENTRYPOINT ["/usr/local/bin/azguard"]
CMD ["serve", "--bind", "0.0.0.0", "--port", "10050", "--admin-port", "10051", "--in-memory", "--allow-remote-admin-mint"]

FROM runtime AS prebuilt
ARG TARGETARCH
COPY --chmod=0755 prebuilt/linux/${TARGETARCH}/azguard /usr/local/bin/azguard

FROM runtime AS source
COPY --from=linux-binary /azguard /usr/local/bin/azguard
COPY --from=build --chown=65532:65532 /data /data
WORKDIR /data
