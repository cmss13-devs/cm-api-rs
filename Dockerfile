FROM node:22-alpine AS frontend-builder
WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ .
ARG VITE_API_PATH=/api
ENV VITE_API_PATH=${VITE_API_PATH}
RUN npm run build

FROM rust:1.89-bookworm AS backend-builder
WORKDIR /usr/src/app

COPY backend/Cargo.toml Cargo.toml
COPY backend/Cargo.lock Cargo.lock

# Create dummy src to build dependencies
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release --locked

# Copy actual source and rebuild (only recompiles app code, not dependencies)
COPY backend/src/ src/
RUN touch src/main.rs && cargo build --release --locked \
    && target/release/cm-api-rs --openapi > /tmp/openapi.json \
    && grep -q '"/api/ss14auth/ready"' /tmp/openapi.json \
    && grep -q '"/api/ss14auth/api/link-status"' /tmp/openapi.json

# Stage 3: Runtime
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=backend-builder /usr/src/app/target/release/cm-api-rs /usr/local/bin/cm-api-rs
COPY --from=frontend-builder /app/dist /var/www/static

CMD ["cm-api-rs"]
