<!---
This man page can be generated using ronn - https://rtomayko.github.io/ronn/
-->

# minisign(1) -- A dead simple tool to sign files and verify signatures.

## SYNOPSIS

`minisign` -G [-E] [-f] [-p pubkey_file] [-s seckey_file] [-W]

`minisign` -R [-E | -s seckey_file] [-p pubkey_file]

`minisign` -C [-E | -s seckey_file] [-W]

`minisign` -S [-l] [-x sig_file] [-E | -s seckey_file] [-c untrusted_comment] [-t trusted_comment] -m file [file ...]

`minisign` -V [-H] [-x sig_file] [-p pubkey_file | -P pubkey] [-o] [-q] [-Q] -m file

## DESCRIPTION

**Minisign** is a dead simple tool to sign files and verify signatures.

It is portable, lightweight, and uses SLH-DSA signatures, that are expected to remain secure even if large quantum computers are built. [Ed25519](http://ed25519.cr.yp.to/) keys are also supported.

## OPTIONS

These options control the actions of `minisign`.

- `-G`:
  Generate a new key pair
- `-C`:
  Change/remove the password of a secret key
- `-R`:
  Recreate a public key file from a secret key file
- `-S`:
  Sign files
- `-V`:
  Verify that a signature is valid for a given file
- `-E`:
  Use an Ed25519 key instead of an SLH-DSA key. Combined with -G, creates an Ed25519 key pair. Combined with -S, -R or -C, uses the default Ed25519 secret key
- `-H`:
  Combined with -V, requires the signature to be prehashed
- `-l`:
  Sign using the legacy format. This requires an Ed25519 key
- `-m <file>`:
  File to sign/verify
- `-o`:
  Combined with -V, output the file content after verification.
  The file may be read again for that, so it can't be a pipe, and it must not be writable by anyone you don't trust.
- `-p <pubkey_file>`:
  Public key file (default: ./minisign2.pub or ./minisign.pub)
- `-P <pubkey>`:
  Public key, as a base64 string
- `-s <seckey_file>`:
  Secret key file (default: ~/.minisign/minisign2.key or ~/.minisign/minisign.key)
- `-W`:
  Do not encrypt/decrypt the secret key with a password
- `-x <sig_file>`:
  Signature file (default: &lt;file&gt;.minisig2, or &lt;file&gt;.minisig with an Ed25519 key)
- `-c <comment>`:
  Add a one-line untrusted comment
- `-t <comment>`:
  Add a one-line trusted comment
- `-q`:
  Quiet mode, suppress output
- `-Q`:
  Pretty quiet mode, only print the trusted comment
- `-f`:
  Force. Combined with -G, overwrite a previous key pair
- `-v`:
  Display version number

## EXAMPLES

Creating a key pair

`minisign` -G

The public key is printed and put into the `minisign2.pub` file. The secret key is encrypted and saved as a file named `~/.minisign/minisign2.key`.

Minisign 0.12 and earlier can't verify signatures made with this key pair. To create an Ed25519 key pair, that works with all versions:

`minisign` -G -E

The files are then named `minisign.pub` and `~/.minisign/minisign.key`.

Signing files

$ `minisign` -Sm myfile.txt
$ `minisign` -Sm myfile.txt myfile2.txt \*.c

Or to include a comment in the signature, that will be verified and displayed when verifying the file:

$ `minisign` -Sm myfile.txt -t 'This comment will be signed as well'

The secret key is loaded from `${MINISIGN_CONFIG_DIR}/minisign2.key`, `~/.minisign/minisign2.key`, or its path can be explicitly set with the `-s <path>` command-line switch. If there is no such file, or with `-E` or `-l`, `minisign.key` is used instead.

Verifying a file

$ `minisign` -Vm myfile.txt -P &lt;pubkey&gt;

or

$ `minisign` -Vm myfile.txt -p minisign2.pub

This requires the signature `myfile.txt.minisig2` (or `myfile.txt.minisig` with an Ed25519 key) to be present in the same directory.

The public key can either reside in a file (`./minisign2.pub` or `./minisign.pub` by default) or be directly specified on the command line.

## NOTES

Signature files include an untrusted comment line that can be freely modified even after the signature is created.

They also include a second comment line that cannot be modified without the secret key.

Trusted comments can be used to add instructions or application-specific metadata such as the intended file name, timestamps, resource identifiers, or version numbers to prevent downgrade attacks.

OpenBSD's `signify(1)` is conceptually similar to Minisign. Minisign creates signatures that can be verified by `signify` when using an Ed25519 key; however, signatures created by `signify` cannot be verified with Minisign because Minisign expects a trusted comment section to be present. Trusted comments are crucial for describing what has been signed, in addition to merely confirming that a signature exists.

## AUTHOR

Frank Denis (github [at] pureftpd [dot] org)
