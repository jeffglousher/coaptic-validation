FROM rust:1.99.1-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git ca-certificates pkg-config libmbedtls-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
ADD fixture.tar.gz ./
ADD core.tar.gz ./coaptic/
ARG LIBCOAP_REV=851533c3cf63d16984d370ce39d586ecb3694971
RUN git init -q libcoap && git -C libcoap fetch -q --depth=1 https://github.com/obgm/libcoap.git "$LIBCOAP_REV" && git -C libcoap checkout -q --detach FETCH_HEAD && \
    cmake -S tools/benchmark/peers/libcoap -B /tmp/c-build -DCMAKE_BUILD_TYPE=RelWithDebInfo -DLIBCOAP_SOURCE=/src/libcoap -DBENCH_ENABLE_SECURITY=ON -DBENCH_DTLS_BACKEND=mbedtls && \
    cmake --build /tmp/c-build --parallel 2 && mkdir /out && cp /tmp/c-build/bench-libcoap /out/
ENV CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
WORKDIR /src/tools/benchmark/native
RUN cargo test --locked --release -p bench-rust-server --bin bench-rust-server && \
    cargo build --locked --release -p bench-rust-server --bin bench-rust-server --bin bench-native-client && \
    cp target/release/bench-rust-server target/release/bench-native-client /out/ && \
    rustc -Vv > /out/rustc.txt && cc --version > /out/cc.txt

FROM python:3.13-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /bench
RUN apt-get update && apt-get install -y --no-install-recommends libmbedtls21 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ /bench/bin/
COPY --from=build /src/tools/benchmark/protected/ /bench/protected/
RUN pip install --no-cache-dir --only-binary=:all: -r protected/requirements.txt
COPY --from=build /src/tools/benchmark/native_profiles.py /src/tools/benchmark/native_diagnostic.py /src/tools/benchmark/udp_readiness.py /src/tools/benchmark/compare_ack.py /src/tools/benchmark/campaign.py /bench/
COPY run.py sources.json ./
CMD ["python", "/bench/run.py"]
