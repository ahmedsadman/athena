# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
ARG VERSION=dev
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/athena ./cmd/athena \
 && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="athena" \
      org.opencontainers.image.description="Single-user self-hosted secrets manager" \
      org.opencontainers.image.source="https://github.com/OWNER/athena" \
      org.opencontainers.image.version="${VERSION}"
# Kamal only deploys images labelled with its service name (config/deploy.yml `service:`).
# It adds this itself when it builds; CI builds the image, so the label lives here.
LABEL service="athena"
COPY --from=build /out/athena /usr/local/bin/athena
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
EXPOSE 8080
ENV ATHENA_DATA_DIR=/data
# No ENTRYPOINT on purpose: `docker exec ... athena <cmd>` and
# `kamal app exec 'athena set-password'` must work as-is.
CMD ["athena", "serve"]
