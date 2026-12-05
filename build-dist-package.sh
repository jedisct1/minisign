#! /bin/sh

set -e

files=$(git ls-files)
tar czpvf minisign-2.0.tar.gz $files
minisign -s ~/.minisign/minisign.key -Sm minisign-2.0.tar.gz
minisign -s ~/.minisign/minisign2.key -Sm minisign-2.0.tar.gz
