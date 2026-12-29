# SPDX-License-Identifier: GPL-3.0-or-later
# The probe image: one static binary, nothing else. The eBPF object is
# embedded in the binary by bpf2go; build it with `make generate` first.
# go.mod needs Go ≥ 1.27 (a dependency's minimum). Release builds pin this
# image by digest, like the probe image itself.
FROM docker.io/library/golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /probe ./cmd/probe

FROM scratch
COPY --from=build /probe /probe
ENTRYPOINT ["/probe"]
