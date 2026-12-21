FROM golang:1.21-bookworm AS builder-server
COPY server/. /root/togettoyou/
WORKDIR /root/togettoyou/
RUN go test -v -mod=vendor -run TestCertTypeModes ./pkg/appstore/... && go test -v -mod=vendor -run "TestValidateCertKeyAndTokens|TestBuildCertBundleZip" ./internal/svc/... \
    && CGO_ENABLED=1 go build -v -mod=vendor -o ipashare cmd/server/main.go

FROM node:16.17.1-alpine AS builder-web
WORKDIR /app
COPY web/package*.json ./
RUN yarn install
COPY web/. .
RUN yarn run build:prod

FROM debian:bookworm-slim AS builder-zsign
RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates g++ make pkg-config libssl-dev libzip-dev zlib1g-dev \
    && git clone --depth 1 https://github.com/zhlynn/zsign.git /tmp/zsign \
    && cd /tmp/zsign/build/linux \
    && make \
    && cp /tmp/zsign/bin/zsign /usr/local/bin/zsign \
    && /usr/local/bin/zsign -v \
    && rm -rf /tmp/zsign /var/lib/apt/lists/*

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl zip unzip ca-certificates libssl3 libzip4 tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /root/togettoyou/
COPY --from=builder-server /root/togettoyou/ipashare ./
COPY --from=builder-server /root/togettoyou/conf/ ./conf/
COPY --from=builder-web /app/dist/ ./dist/
COPY --from=builder-zsign /usr/local/bin/zsign /bin/zsign
RUN chmod +x ./ipashare /bin/zsign
ENTRYPOINT ["./ipashare"]
