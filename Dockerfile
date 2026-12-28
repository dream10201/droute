FROM rust:1-alpine AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY droute.example.toml ./
RUN cargo test --locked --release && cargo build --locked --release

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/dream10201/droute"
COPY --from=build /src/target/release/droute /droute
COPY droute.example.toml /droute.toml
USER 65532:65532
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/droute"]
CMD ["/droute.toml"]
