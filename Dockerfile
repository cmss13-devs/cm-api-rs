# syntax=docker/dockerfile:1.7
FROM node:20-alpine AS frontend-builder
WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ .
ARG VITE_API_PATH=/api
ENV VITE_API_PATH=${VITE_API_PATH}
RUN npm run build

FROM rust:1.99.1-bookworm AS viewer-builder
ARG WASM_BINDGEN_VERSION=0.2.130
ARG WASM_BINDGEN_SHA256=9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f
# clang and llvm-ar build zstd-sys's C for wasm32
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown \
	&& curl -sSfLo /tmp/wasm-bindgen.tar.gz https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}/wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl.tar.gz \
	&& echo "${WASM_BINDGEN_SHA256}  /tmp/wasm-bindgen.tar.gz" | sha256sum -c - \
	&& tar -xzf /tmp/wasm-bindgen.tar.gz -C /usr/local/bin --strip-components=1 wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl/wasm-bindgen

ADD https://github.com/hry-gh/blackbox-sisyphe.git#cmss13-planes /src
WORKDIR /src/crates/replay-native
RUN cargo build --release --locked --target wasm32-unknown-unknown \
	&& wasm-bindgen --target web --no-typescript --out-dir web/pkg \
	target/wasm32-unknown-unknown/release/replay-native.wasm

FROM rust:1.89 AS backend-builder
WORKDIR /usr/src/app

COPY backend/Cargo.toml Cargo.toml
COPY backend/Cargo.lock Cargo.lock

# Create dummy src to build dependencies
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release

# Copy actual source and rebuild (only recompiles app code, not dependencies)
COPY backend/src/ src/
RUN touch src/main.rs && cargo build --release

# Stage 3: Runtime
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=backend-builder /usr/src/app/target/release/cm-api-rs /usr/local/bin/cm-api-rs
COPY --from=frontend-builder /app/dist /var/www/static
COPY --from=viewer-builder /src/crates/replay-native/web /var/www/static/replay-viewer

CMD ["cm-api-rs"]
