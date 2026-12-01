# syntax=docker/dockerfile:1.7
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p harbor-control && cp target/release/harbor-control /harbor-control
RUN mkdir /empty-keys

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /harbor-control /usr/local/bin/harbor-control
# A new named volume copies this directory's ownership, so the non-root user can write keys.
COPY --from=build --chown=nonroot:nonroot /empty-keys /run/harbor/keys
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/harbor-control"]
CMD ["serve"]
