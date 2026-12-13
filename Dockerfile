FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/paysplit ./cmd/api
RUN go install github.com/pressly/goose/v3/cmd/goose@v3.24.1

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /out/paysplit /app/paysplit
COPY --from=build /go/bin/goose /app/goose
COPY migrations /app/migrations
COPY openapi.yaml /app/openapi.yaml
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh
EXPOSE 8080
ENTRYPOINT ["/app/docker-entrypoint.sh"]
