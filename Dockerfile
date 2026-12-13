FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY src ./src
COPY docs ./docs
RUN go generate ./docs
RUN CGO_ENABLED=0 go build -trimpath -o /out/ginkgoid-rp ./src

FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 -m 0700 /data /run/ginkgoid-rp
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ginkgoid-rp /usr/local/bin/ginkgoid-rp
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ginkgoid-rp"]
