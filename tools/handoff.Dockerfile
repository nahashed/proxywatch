FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src/bin/handoff src/bin/handoff
RUN cargo build --locked --bin handoff

FROM scratch
COPY --from=build /src/target/debug/handoff /handoff
