FROM node:24-alpine AS console
WORKDIR /src/console
COPY console/package*.json ./
RUN npm ci
COPY console/ ./
RUN npm run build

FROM rust:1.97-bookworm AS server
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY aegis.example.yaml ./
COPY deploy/ deploy/
COPY --from=console /src/console/dist console/dist
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=server /src/target/release/aegis /usr/local/bin/aegis
COPY aegis.example.yaml /etc/aegis/aegis.yaml
VOLUME ["/data"]
EXPOSE 4000
ENTRYPOINT ["/usr/local/bin/aegis"]
CMD ["serve", "--config", "/etc/aegis/aegis.yaml", "--data-dir", "/data"]
