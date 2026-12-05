#! /bin/sh

set -e

VERSION="2.0.0"

if ! git diff --quiet HEAD; then
  echo "The tarball is built from HEAD, so commit or stash your changes first" >&2
  exit 1
fi

git archive --format=tar.gz -9 --prefix="minisign-${VERSION}/" -o "minisign-${VERSION}.tar.gz" HEAD
minisign -s ~/.minisign/minisign.key -Sm "minisign-${VERSION}.tar.gz"
minisign -s ~/.minisign/minisign2.key -Sm "minisign-${VERSION}.tar.gz"
