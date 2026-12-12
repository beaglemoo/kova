# syntax=docker/dockerfile:1
FROM golang:1.26.12-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}" \
    -o /out/kova ./cmd/kova

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/kova /usr/bin/kova
USER nonroot:nonroot
EXPOSE 80 443
ENTRYPOINT ["/usr/bin/kova"]
CMD ["run", "--config", "/etc/kova/Caddyfile", "--adapter", "caddyfile"]
