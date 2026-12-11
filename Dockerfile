# syntax=docker/dockerfile:1
#
#   docker build -t bugraiser .
#   docker run --rm -v "$PWD:/work:ro" -v bugraiser-data:/data bugraiser scan repo /work --offline
#
# Findings are stored in /data/bugraiser.db; mount a volume there to keep them.

FROM rust:1.89-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked \
    && cp target/release/bugraiser /bugraiser \
    && mkdir /data

# Distroless: glibc, CA certificates, and an unprivileged user; no shell or
# package manager in the final image.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /bugraiser /usr/local/bin/bugraiser
COPY --from=build --chown=nonroot:nonroot /data /data
ENV BUGRAISER_DATABASE=/data/bugraiser.db
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/bugraiser"]
CMD ["--help"]
