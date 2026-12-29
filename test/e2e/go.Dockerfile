# SPDX-License-Identifier: GPL-3.0-or-later
FROM docker.io/library/golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY app ./app
RUN CGO_ENABLED=0 go build -trimpath -o /e2eapp ./app

FROM docker.io/library/alpine:3.23.3
COPY --from=build /e2eapp /e2eapp
ENTRYPOINT ["/e2eapp"]
