# Minisign

![CodeQL scan](https://github.com/jedisct1/minisign/workflows/CodeQL%20scan/badge.svg)
![Release](https://img.shields.io/github/v/release/jedisct1/minisign)

A dead simple tool to sign files and verify signatures.

## Table of Contents

- [Minisign](#minisign)
  - [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Documentation](#documentation)
  - [Installation](#installation)
    - [Prebuilt packages](#prebuilt-packages)
    - [Building with Zig](#building-with-zig)
    - [Building with cmake and gcc or clang](#building-with-cmake-and-gcc-or-clang)
  - [Usage](#usage)
    - [Generating a key pair](#generating-a-key-pair)
    - [Signing files](#signing-files)
    - [Verifying signatures](#verifying-signatures)
  - [Verification of official releases](#verification-of-official-releases)
  - [Docker](#docker)
  - [Compatibility with signify](#compatibility-with-signify)
  - [Signature determinism](#signature-determinism)
  - [Additional tools, libraries and implementations](#additional-tools-libraries-and-implementations)

## Overview

Minisign is a tool to sign files and verify signatures. It's designed to be:

- Simple to use
- Secure (based on modern cryptography)
- Minimal (focused on doing one thing well)
- Cross-platform

Minisign uses [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) signatures, that are expected to remain secure even if large quantum computers are built.

[Ed25519](https://ed25519.cr.yp.to/) keys, with smaller and faster signatures, are also supported.

## Documentation

For comprehensive documentation, please refer to the [Minisign documentation](https://jedisct1.github.io/minisign/) website or the included man page.

## Installation

### Prebuilt packages

Minisign is available in various package managers:

| Platform             | Command                  |
| -------------------- | ------------------------ |
| macOS (Homebrew)     | `brew install minisign`  |
| Windows (Scoop)      | `scoop install minisign` |
| Windows (Chocolatey) | `choco install minisign` |

### Building with Zig

**Dependencies:**

- [libsodium](https://libsodium.org/) (optional)
- [zig](https://ziglang.org) (version 0.15.1 or later)

**Compilation options:**

1. With libsodium, dynamically linked:

```sh
zig build -Doptimize=ReleaseSmall
```

2. With libsodium, statically linked:

```sh
zig build -Doptimize=ReleaseSmall -Dstatic
```

3. Without libsodium (no dependencies required, easy to cross-compile):

```sh
zig build -Doptimize=ReleaseSmall -Dwithout-libsodium
```

The resulting binary can be found in `zig-out/bin/minisign`.

For faster execution at the cost of larger binary size, you can replace `ReleaseSmall` with `ReleaseFast` in any of the above commands.

WASI is not supported any more. If you need it, use [minizign](https://github.com/jedisct1/zig-minisign) instead.

### Building with cmake and gcc or clang

**Dependencies:**

- [libsodium](https://libsodium.org/) (required)
- CMake
- pkg-config
- GCC or Clang

**Compilation:**

```sh
mkdir build
cd build
cmake ..
make
make install  # with appropriate permissions
```

**Alternative configuration for static binaries:**

```sh
cmake -D STATIC_LIBSODIUM=1 ..
```

or:

```sh
cmake -D BUILD_STATIC_EXECUTABLES=1 ..
```

## Usage

### Generating a key pair

```sh
minisign -G
```

This creates:

- A public key (`minisign2.pub` by default)
- A password-protected secret key (`~/.minisign/minisign2.key` by default)

Minisign 0.12 and earlier can't verify signatures made with this key pair.
If your users have not upgraded yet, create an Ed25519 key pair instead:

```sh
minisign -G -E
```

The files are then named `minisign.pub` and `minisign.key`, so you can have both kinds of keys.

### Signing files

```sh
minisign -S -m file.txt
```

This creates a signature file named `file.txt.minisig2`, or `file.txt.minisig` with an Ed25519 key.

If you have both kinds of keys, add `-E` to use the Ed25519 key.

To add a trusted comment that will be verified:

```sh
minisign -S -m file.txt -t "Trusted comment here"
```

### Verifying signatures

```sh
minisign -Vm file.txt -p minisign2.pub
```

or with a public key directly:

```sh
minisign -Vm file.txt -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

## Verification of official releases

Tarballs and precompiled binaries from the project can be verified with the following public key:

```text
RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

Since version 2.0, they are also signed with an SLH-DSA key:

```text
U0ydTozIP3s57PgrY/1q9ZDA1h28+6Yg2Omth5KCXI18cSA/YcLZe3ks
```

## Docker

Minisign is available as a Docker image:

```sh
docker run -i --rm jedisct1/minisign
```

Example of generating a key for the first time and then signing a local file:

```sh
docker run -i --rm -v .:/minisign jedisct1/minisign \
  -s minisign2.key -G
```

```sh
docker run -i --rm -v .:/minisign jedisct1/minisign \
  -s minisign2.key -S -m files_to_sign
```

`-s minisign2.key` creates and uses the secret key; the public key will be named `minisign2.pub`.

Important: create a backup and do not commit or share your generated private key file `minisign2.key`.

Example of verifying a signature using the Docker image:

```sh
docker run -i --rm -v .:/minisign jedisct1/minisign \
  -Vm file_to_verify -p minisign2.pub
```

`-p minisign2.pub` may be omitted if the default name has been generated.

The image can be verified with the following cosign public key:

```text
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExjZWrlc6c58W7ZzmQnx6mugty99C
OQTDtJeciX9LF9hEbs1J1fzZHRdRhV4OTqcq0jTW9PXnrSSZlk1fbkE/5w==
-----END PUBLIC KEY-----
```

## Compatibility with signify

Minisign is compatible with [signify](https://www.openbsd.org/papers/bsdcan-signify.html), the OpenBSD signing tool. Signatures created with signify can be verified with minisign, and vice versa.

This only applies to Ed25519 keys.

## Signature determinism

This implementation uses deterministic Ed25519 signatures, unless libsodium was compiled with the `ED25519_NONDETERMINISTIC` macro defined. This adds random noise to the computation of EdDSA nonces.

Other implementations can choose to use non-deterministic signatures by default. They will remain fully interoperable with implementations using deterministic signatures.

SLH-DSA signatures are always randomized, so signing the same file twice gives different signatures.

## Additional tools, libraries and implementations

[minizign](https://github.com/jedisct1/zig-minisign) is a reference implementation. This is where new features are going to be implemented first.

Other tools and libraries:

- [minisign-misc](https://github.com/JayBrown/minisign-misc) - Set of workflows and scripts for macOS to verify and sign files
- [go-minisign](https://github.com/jedisct1/go-minisign) - Go module to verify Minisign signatures
- [rust-minisign](https://github.com/jedisct1/rust-minisign) - Minisign library in pure Rust
- [rsign2](https://github.com/jedisct1/rsign2) - Reimplementation of the command-line tool in Rust
- [minisign (go)](https://github.com/aead/minisign) - Rewrite in Go language (CLI and library)
- [minisign-verify](https://github.com/jedisct1/rust-minisign-verify) - Small Rust crate to verify Minisign signatures
- [minisign-net](https://github.com/bitbeans/minisign-net) - .NET library for Minisign signatures
- [minisign](https://github.com/chm-diederichs/minisign) - JavaScript implementation
- WebAssembly implementations: [rsign2](https://wapm.io/package/jedisct1/rsign2) and [minisign-cli](https://wapm.io/package/jedisct1/minisign) on WAPM
- [minisign-php](https://github.com/soatok/minisign-php) - PHP implementation
- [py-minisign](https://github.com/x13a/py-minisign) - Python implementation
- [minisign](https://hexdocs.pm/minisign/Minisign.html) - Elixir implementation (verification only)
- [minisign-java](https://github.com/linux-china/minisign-java) - Java implementation
- [minisign4j](https://codeberg.org/FalsePattern/minisign4j) - Java implementation (CLI and library)
