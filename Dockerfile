FROM ubuntu:24.04 AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git libssl-dev libargon2-dev ca-certificates gcovr && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

RUN cmake -S . -B build -DENABLE_COVERAGE=OFF && \
    cmake --build build -j$(nproc) && \
    ctest --test-dir build --output-on-failure

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 libargon2-1 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app/build/auth_server /app/auth_server
COPY certs /app/certs
COPY docs/openapi.yaml /app/docs/openapi.yaml

EXPOSE 8443
CMD ["/app/auth_server"]
