# SPDX-License-Identifier: GPL-3.0-or-later
# The probe image: one static binary, nothing else. The eBPF object is
# embedded in the binary by bpf2go; build it with `make generate` first.
# The Go build runs on the build machine's platform and cross-compiles for each
# target (docker buildx --platform linux/amd64,linux/arm64): the eBPF object is
# the same for both. golang:1.27 (go.mod needs Go ≥ 1.27), pinned by digest.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /probe ./cmd/probe

FROM scratch
COPY --from=build /probe /probe
ENTRYPOINT ["/probe"]
