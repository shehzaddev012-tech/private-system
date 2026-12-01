# syntax=docker/dockerfile:1.7
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p harbor-relay && cp target/release/harbor-relay /harbor-relay

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /harbor-relay /usr/local/bin/harbor-relay
USER nonroot
EXPOSE 3478/udp 443/udp
ENTRYPOINT ["/usr/local/bin/harbor-relay"]
