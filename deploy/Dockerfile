FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/gopq . \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/mysql-client ./examples/mysql/client \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/mysql-certgen ./examples/mysql/certgen \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/peers ./examples/peers \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/aws-demo ./examples/aws
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/gcs-demo ./examples/gcp/gcs
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/azure-blob-demo ./examples/azure/blob
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/certsign-demo ./examples/certsign

FROM alpine:3.24
RUN apk add --no-cache ca-certificates
COPY --from=build /out/* /usr/local/bin/
WORKDIR /work
ENTRYPOINT ["gopq"]
