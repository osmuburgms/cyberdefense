FROM debian:bookworm-slim AS download

ARG TARGETARCH
ARG AGAVE_VERSION=3.1.10
ARG AGAVE_SHA256=a7205ff29bcf0f7199740225ecae2b85a28ea9668892d5ec21bd9749882984a1

RUN test "$TARGETARCH" = amd64 \
    && apt-get update \
    && apt-get install -y --no-install-recommends bzip2 ca-certificates curl \
    && curl --fail --silent --show-error --location --retry 3 \
        "https://github.com/anza-xyz/agave/releases/download/v${AGAVE_VERSION}/solana-release-x86_64-unknown-linux-gnu.tar.bz2" \
        --output /tmp/agave.tar.bz2 \
    && echo "$AGAVE_SHA256  /tmp/agave.tar.bz2" | sha256sum --check \
    && mkdir /agave \
    && tar -xjf /tmp/agave.tar.bz2 -C /agave --strip-components=2 \
        solana-release/bin/solana solana-release/bin/solana-keygen solana-release/bin/solana-test-validator

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10002 -g 10002 /var/lib/solana/ledger
COPY --from=download /agave/ /usr/local/bin/
COPY --chmod=755 start-validator.sh /usr/local/bin/

ENV RUST_LOG=warn
USER 10002:10002
WORKDIR /var/lib/solana

EXPOSE 8899/tcp
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=8 \
    CMD test "$(solana slot --commitment finalized --url http://127.0.0.1:8899)" -gt 1

CMD ["start-validator.sh"]
