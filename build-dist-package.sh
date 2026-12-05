#! /bin/sh

tar czpvf minisign-2.0.tar.gz $(git ls-files)
minisign -s ~/.minisign/minisign.key -Sm minisign-2.0.tar.gz
minisign -s ~/.minisign/minisign2.key -Sm minisign-2.0.tar.gz
