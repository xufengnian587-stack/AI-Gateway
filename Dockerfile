FROM golang:1.26-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath \
    -tags 'embed_webui,netgo,osusergo,sqlite_omit_load_extension' \
    -ldflags '-s -w' -o /out/ai-gateway ./cmd/ai-gateway

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=build /out/ai-gateway /usr/local/bin/ai-gateway
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/ai-gateway"]
CMD ["-config", "/etc/ai-gateway/config.yaml"]
