# syntax=docker/dockerfile:1.7

ARG GO_IMAGE=golang:1.26.12-alpine3.24@sha256:f473c015711368d851c672cbbffac9492ca04923772cac4ca142e41a1c18f183
ARG ALPINE_IMAGE=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

FROM ${GO_IMAGE} AS builder

ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG ASTER_COMMAND=business-gateway
RUN sha256sum -c contracts.sha256 && case "${ASTER_COMMAND}" in business-gateway|openapi-gateway) true ;; *) exit 1 ;; esac
RUN CGO_ENABLED=0 GOOS=linux go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/ones "./cmd/${ASTER_COMMAND}"

FROM ${ALPINE_IMAGE} AS runtime

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S ones \
    && adduser -u 10001 -S -G ones -H -s /sbin/nologin ones

COPY --from=builder /out/ones /usr/local/bin/ones

USER 10001:10001
EXPOSE 8080 8081

ENTRYPOINT ["/usr/local/bin/ones"]
CMD ["serve"]
