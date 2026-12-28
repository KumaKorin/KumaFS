# Stage 1: Build MUI Material 3 Expressive WebAdmin
FROM node:22-alpine AS web-builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build static zero-CGO Go binary embedding WebAdmin & rclone drivers
FROM golang:1.26-alpine AS go-builder
ARG VERSION=v0.1.1-beta
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /app/internal/adminapi/ui ./internal/adminapi/ui
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /kumafs ./cmd/kumafs

# Stage 3: Minimal runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata mailcap
WORKDIR /data
COPY --from=go-builder /kumafs /usr/local/bin/kumafs

EXPOSE 6767 9000 9001 2022
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/kumafs", "serve"]
