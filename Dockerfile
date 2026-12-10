FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates
RUN cargo build --release
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 rustcache && mkdir /data && chown 10001 /data
COPY --from=build /src/target/release/rustcache /usr/local/bin/rustcache
USER 10001
ENV RUSTCACHE_ADDR=0.0.0.0:6380 RUSTCACHE_DB=/data/rustcache.redb
EXPOSE 6380
VOLUME ["/data"]
ENTRYPOINT ["rustcache"]
