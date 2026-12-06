# Linux runner for the sanitizer paths that cannot run on macOS: LeakSanitizer,
# ThreadSanitizer, MemorySanitizer, and `go build -asan`. Not yet run: the
# development machine has no Docker daemon. Use on any Linux box.
FROM golang:1.27-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libclang-rt-dev make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ENV CGO_ENABLED=1 CC=clang
CMD ["./run-linux.sh"]
