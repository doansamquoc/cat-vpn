FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    pkg-config \
    libgtk-4-dev \
    libadwaita-1-dev \
    librsvg2-common \
    curl \
    ca-certificates \
    dpkg-dev \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal \
    && /root/.cargo/bin/cargo install cargo-deb --locked

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /src
COPY . .

RUN cargo test --workspace \
    && cargo build --workspace --release \
    && cargo deb -p cat-vpn-gui --no-build -o /out
