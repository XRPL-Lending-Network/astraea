# Astraea and the witness tools. Every binary is on PATH; the default command
# prints the flags of astraea-ingest. See docs/running.md.
FROM rust:1.99.1-slim-trixie AS build
WORKDIR /src
COPY . .
# jemalloc is built with make.
RUN apt-get update && apt-get install -y --no-install-recommends make
RUN cargo build --release --locked --workspace --bins \
 && mkdir /out \
 && cp target/release/astraea-ingest target/release/astraea-snapshot \
       target/release/astraea-state target/release/astraea-xrpla \
       target/release/witness-archiver target/release/witness-unl \
       target/release/witness-verify /out/

FROM debian:trixie-slim
# Root certificates for HTTPS are built into the binaries.
RUN useradd --system --uid 10001 --create-home --home-dir /var/lib/astraea astraea
COPY --from=build /out/ /usr/local/bin/
USER astraea
VOLUME /var/lib/astraea
# SIGINT stops astraea-ingest between two ledgers.
STOPSIGNAL SIGINT
CMD ["astraea-ingest", "--help"]
