#! /bin/sh

tar czpvf minisign-0.12.tar.gz $(git ls-files)
minisign -s ~/.minisign/minisign.key -Sm minisign-0.12.tar.gz
