# syntax=docker/dockerfile:1
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV RUSTUP_HOME=/usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:/usr/local/bin:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    xz-utils \
    zstd \
    tar \
    cpio \
    git \
    make \
    gcc \
    g++ \
    gcc-x86-64-linux-gnu \
    clang \
    lld \
    musl-tools \
    bc \
    bison \
    flex \
    libelf-dev \
    libssl-dev \
    pkg-config \
    erofs-utils \
    dosfstools \
    mtools \
    systemd-boot-efi \
    gdisk \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# Fetch official Ubuntu amd64 systemd-bootx64.efi for cross-building x86_64 UEFI EBS AMIs
RUN echo "deb [arch=amd64] http://archive.ubuntu.com/ubuntu noble-updates universe" > /tmp/amd64-efi.list && \
    echo "deb [arch=amd64] http://archive.ubuntu.com/ubuntu noble universe" >> /tmp/amd64-efi.list && \
    apt-get update -o APT::Architecture=amd64 -o Dir::Etc::sourcelist="/tmp/amd64-efi.list" -o Dir::Etc::sourceparts="-" && \
    apt-get download -o APT::Architecture=amd64 -o Dir::Etc::sourcelist="/tmp/amd64-efi.list" -o Dir::Etc::sourceparts="-" systemd-boot-efi:amd64 && \
    dpkg-deb -x systemd-boot-efi_*_amd64.deb /tmp/efi-x64 && \
    cp /tmp/efi-x64/usr/lib/systemd/boot/efi/systemd-bootx64.efi /usr/lib/systemd/boot/efi/systemd-bootx64.efi && \
    rm -rf /tmp/efi-x64 systemd-boot-efi_*_amd64.deb /tmp/amd64-efi.list /var/lib/apt/lists/* && \
    ls -lh /usr/lib/systemd/boot/efi/systemd-boot*.efi

# Install Rust stable + nightly (with rust-src for bpfel-unknown-none) + ARM64 & x86_64 musl targets
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --default-toolchain stable --profile minimal && \
    rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl && \
    rustup toolchain install nightly --profile minimal --component rust-src

# Install prebuilt static bpf-linker matching container arch
RUN ARCH="$(uname -m)" && \
    curl -fL "https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-${ARCH}-unknown-linux-musl.tar.zst" \
      -o /tmp/bpf-linker.tar.zst && \
    tar --zstd -xvf /tmp/bpf-linker.tar.zst -C /usr/local/bin && \
    chmod +x /usr/local/bin/bpf-linker && \
    rm -f /tmp/bpf-linker.tar.zst && \
    bpf-linker --version

# Cross-compile C headers for x86_64 static musl builds (e.g., `ring` on arm64 builder)
RUN apt-get update && apt-get install -y --no-install-recommends libc6-dev-amd64-cross && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
