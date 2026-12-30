FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd cmd
COPY internal internal
COPY pkg pkg
RUN CGO_ENABLED=0 go build -trimpath -o /out/tender-enclave ./cmd/tender-enclave
RUN mkdir /out/data

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/tender-enclave /tender-enclave
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV ENCLAVE_LISTEN_ADDR=:8080 \
    ENCLAVE_KEY_FILE=/data/keys.json \
    ENCLAVE_PUBLIC_KEYS_FILE=/data/public-keys.json
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/tender-enclave"]
