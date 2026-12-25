# Two images:
#   docker build --target core -t waysafe:core .   without Python, for JavaScript and TypeScript
#   docker build -t waysafe .                      with Python, what the hosted service needs
FROM rust:1.99.1-slim-trixie AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p waysafe-cli

FROM debian:trixie-slim AS core
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates git \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --uid 1001 --create-home --shell /usr/sbin/nologin app \
  && install -d -o app -g app /data
COPY --from=build /build/target/release/waysafe /usr/local/bin/waysafe
COPY LICENSE NOTICE /usr/share/doc/waysafe/
ENV WAYSAFE_ENV=production HOST=0.0.0.0 PORT=3000 DATA_DIR=/data
USER app
WORKDIR /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["waysafe", "health"]
ENTRYPOINT ["waysafe"]
CMD ["serve"]

FROM core AS python
USER root
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 \
  && rm -rf /var/lib/apt/lists/*
ENV PYTHON_COMMAND=python3
USER app
