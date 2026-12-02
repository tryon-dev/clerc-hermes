#!/usr/bin/env bash
# Builds the hardened Clerc image: the upstream Dockerfile of this checkout, then Dockerfile.clerc.
# Run from a checkout at the pinned tag; the image tag carries the tag and the fork commit.
set -euo pipefail
cd "$(dirname "$0")/../.."
tag="$(git describe --tags --abbrev=0 --match 'v*')"
rev="$(git rev-parse --short HEAD)"
docker build -f Dockerfile -t "clerc-hermes-base:${tag}" .
docker build -f Dockerfile.clerc --build-arg "BASE_IMAGE=clerc-hermes-base:${tag}" -t "clerc-hermes:${tag}-${rev}" -t "clerc-hermes:${tag}" .
echo "built clerc-hermes:${tag}-${rev}"
