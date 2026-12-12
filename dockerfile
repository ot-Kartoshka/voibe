FROM ubuntu:rolling AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        g++ \
        cmake \
        make \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DVOIBE_BUILD_TESTS=OFF && \
    cmake --build build --parallel "$(nproc)"

FROM ubuntu:rolling AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libstdc++6 \
        libc6 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/build/voibe /usr/local/bin/voibe

ENTRYPOINT ["/usr/local/bin/voibe"]
CMD ["--help"]
