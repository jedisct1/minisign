
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef LIBZODIUM
#    include "libzodium/sodium.h"
#else
#    include <sodium.h>
#endif

#define SLHDSA_IMPLEMENTATION
#include "slh-dsa.h"

#include "base64.h"
#include "get_line.h"
#include "helpers.h"
#include "minisign.h"

#ifndef VERIFY_ONLY
static const char *getopt_options = "CEGSVRHhc:flm:oP:p:qQs:t:vWx:";
#else
static const char *getopt_options = "VhHm:oP:p:qQvx:";
#endif

static void usage(void) __attribute__((noreturn));

static void
usage(void)
{
    puts(
        "Usage:\n"
#ifndef VERIFY_ONLY
        "minisign -G [-E] [-f] [-p pubkey_file] [-s seckey_file] [-W]\n"
        "minisign -R [-E | -s seckey_file] [-p pubkey_file]\n"
        "minisign -C [-E | -s seckey_file] [-W]\n"
        "minisign -S [-l] [-x sig_file] [-E | -s seckey_file] [-c untrusted_comment]\n"
        "            [-t trusted_comment] -m file [file ...]\n"
#endif
        "minisign -V [-H] [-x sig_file] [-p pubkey_file | -P pubkey] [-o] [-q] [-Q]\n"
        "            -m file\n"
        "\n"
#ifndef VERIFY_ONLY
        "-G                generate a new key pair\n"
        "-R                recreate a public key file from a secret key file\n"
        "-C                change/remove the password of the secret key\n"
        "-S                sign files\n"
        "-E                use an Ed25519 key instead of an SLH-DSA key\n"
#endif
        "-V                verify that a signature is valid for a given file\n"
        "-H                require input to be prehashed\n"
#ifndef VERIFY_ONLY
        "-l                sign using the legacy format\n"
#endif
        "-m <file>         file to sign/verify\n"
        "-o                combined with -V, output the file content after verification\n"
        "-p <pubkey_file>  public key file (default: ./minisign2.pub or ./minisign.pub)\n"
        "-P <pubkey>       public key, as a base64 string\n"
#ifndef VERIFY_ONLY
        "-s <seckey_file>  secret key file (default: ~/.minisign/minisign2.key or\n"
        "                  ~/.minisign/minisign.key)\n"
        "-W                do not encrypt/decrypt the secret key with a password\n"
#endif
        "-x <sigfile>      signature file (default: <file>.minisig2 or <file>.minisig)\n"
#ifndef VERIFY_ONLY
        "-c <comment>      add a one-line untrusted comment\n"
        "-t <comment>      add a one-line trusted comment\n"
#endif
        "-q                quiet mode, suppress output\n"
        "-Q                pretty quiet mode, only print the trusted comment\n"
#ifndef VERIFY_ONLY
        "-f                force. Combined with -G, overwrite a previous key pair\n"
#endif
        "-v                display version number\n");
    exit(2);
}

static int
is_printable(const char *str)
{
    const unsigned char *p = (const unsigned char *) (const void *) str;

    while (*p != 0U) {
        const unsigned char c = *p++;

        if (c == '\t') {
            continue;
        } else if (c >= 0x20U && c <= 0x7eU) {
            continue;
        } else if (c < 0x20U || c == 0x7fU) {
            return 0;
        } else {
            size_t   need;
            size_t   i;
            uint32_t cp;

            if (c >= 0xc2U && c <= 0xdfU) {
                need = 1U;
            } else if (c >= 0xe0U && c <= 0xefU) {
                need = 2U;
            } else if (c >= 0xf0U && c <= 0xf4U) {
                need = 3U;
            } else {
                return 0;
            }
            for (i = 1U; i <= need; i++) {
                const unsigned char cc = p[i - 1U];

                if (cc == 0U || (cc & 0xc0U) != 0x80U) {
                    return 0;
                }
            }
            if ((c == 0xe0U && p[0] < 0xa0U) || (c == 0xedU && p[0] > 0x9fU) ||
                (c == 0xf0U && p[0] < 0x90U) || (c == 0xf4U && p[0] > 0x8fU)) {
                return 0;
            }
            cp = (uint32_t) (c & (need == 1U ? 0x1fU : need == 2U ? 0x0fU : 0x07U));
            for (i = 1U; i <= need; i++) {
                cp = (cp << 6) | (uint32_t) (p[i - 1U] & 0x3fU);
            }
            if (cp <= 0x1fU || (cp >= 0x7fU && cp <= 0x9fU)) {
                return 0;
            }
            p += need;
        }
    }
    return 1;
}

static KeyAlg
key_alg(const unsigned char sig_alg[2])
{
    if (memcmp(sig_alg, SIGALG_SLHDSA, 2U) == 0) {
        return KEYALG_SLHDSA;
    }
    if (memcmp(sig_alg, SIGALG, 2U) == 0) {
        return KEYALG_ED25519;
    }
    exit_msg("Unsupported signature algorithm");
}

static unsigned char *
message_load_hashed(size_t *message_len, const char *message_file, SigFormat format,
                    const char *trusted_comment, FILE **message_fp)
{
    crypto_generichash_state hs;
    slhdsa_sha256_state      hs_sha256;
    unsigned char            buf[65536U];
    unsigned char           *message;
    FILE                    *fp;
    size_t                   n;

    if ((fp = fopen(message_file, "rb")) == NULL) {
        exit_err(message_file);
    }
    crypto_generichash_init(&hs, NULL, 0U, crypto_generichash_BYTES_MAX);
    slhdsa_sha256_init(&hs_sha256);
    while ((n = fread(buf, 1U, sizeof buf, fp)) > 0U) {
        if (format == SIGFMT_SLHDSA) {
            slhdsa_sha256_update(&hs_sha256, buf, n);
        } else {
            crypto_generichash_update(&hs, buf, n);
        }
    }
    if (!feof(fp)) {
        exit_err(message_file);
    }
    if (message_fp != NULL) {
        if (fseeko(fp, 0, SEEK_SET) != 0) {
            exit_msg("-o can't be used when the message comes from a pipe");
        }
        *message_fp = fp;
    } else {
        xfclose(fp);
    }
    if (format == SIGFMT_SLHDSA) {
        *message_len = 32U + strlen(trusted_comment);
        message      = xmalloc(*message_len);
        slhdsa_sha256_final_words(&hs_sha256, message, 8U);
        memcpy(message + 32U, trusted_comment, *message_len - 32U);
    } else {
        *message_len = crypto_generichash_BYTES_MAX;
        message      = xmalloc(*message_len);
        crypto_generichash_final(&hs, message, *message_len);
    }
    return message;
}

static unsigned char *
message_load(size_t *message_len, const char *message_file, SigFormat format,
             const char *trusted_comment, FILE **message_fp)
{
    FILE          *fp;
    unsigned char *message;
    off_t          message_len_;

    if (format != SIGFMT_ED25519) {
        return message_load_hashed(message_len, message_file, format, trusted_comment, message_fp);
    }
    if ((fp = fopen(message_file, "rb")) == NULL || fseeko(fp, 0, SEEK_END) != 0 ||
        (message_len_ = ftello(fp)) == (off_t) -1 || (fgetc(fp) == EOF && ferror(fp) != 0)) {
        exit_err(message_file);
    }
    if ((uintmax_t) message_len_ > (uintmax_t) SIZE_MAX || message_len_ < (off_t) 0) {
        abort();
    }
    message = xmalloc((*message_len = (size_t) message_len_));
    rewind(fp);
    if (*message_len > 0U && fread(message, *message_len, (size_t) 1U, fp) != 1U) {
        exit_msg("Error while loading the message");
    }
    xfclose(fp);

    return message;
}

static int
output_file(FILE *fp, const char *message_file)
{
    unsigned char buf[65536U];
    size_t        n;

    while ((n = fread(buf, 1U, sizeof buf, fp)) > 0U) {
        if (fwrite(buf, 1U, n, stdout) != n) {
            exit_err(message_file);
        }
    }
    if (!feof(fp) || fflush(stdout) != 0) {
        exit_err(message_file);
    }
    xfclose(fp);

    return 0;
}

static SigStruct *
sig_load(const char *sig_file, unsigned char global_sig[crypto_sign_BYTES], SigFormat *format,
         char trusted_comment[TRUSTEDCOMMENTMAXBYTES], size_t trusted_comment_maxlen)
{
    char       comment[COMMENTMAXBYTES];
    SigStruct *sig_struct;
    FILE      *fp;
    char      *global_sig_s;
    char      *sig_s;
    size_t     global_sig_len;
    size_t     global_sig_s_size;
    size_t     sig_s_size;
    size_t     sig_struct_len;

    if ((fp = fopen(sig_file, "r")) == NULL) {
        exit_err(sig_file);
    }
    if (fgets(comment, (int) sizeof comment, fp) == NULL) {
        exit_msg("Error while reading the signature file");
    }
    if (trim(comment) == 0) {
        exit_msg("Untrusted signature comment too long");
    }
    if (strncmp(comment, COMMENT_PREFIX, (sizeof COMMENT_PREFIX) - 1U) != 0) {
        exit_msg(
            "Untrusted signature comment should start with "
            "\"" COMMENT_PREFIX "\"");
    }
    sig_s_size = B64_MAX_LEN_FROM_BIN_LEN(sizeof *sig_struct) + 2U;
    sig_s      = xmalloc(sig_s_size);
    if (fgets(sig_s, (int) sig_s_size, fp) == NULL) {
        exit_msg("Error while reading the signature file");
    }
    if (trim(sig_s) == 0) {
        exit_msg("The signature is truncated or damaged");
    }
    sig_struct = xmalloc(sizeof *sig_struct);
    if (b64_to_bin((unsigned char *) (void *) sig_struct, sig_s, sizeof *sig_struct, strlen(sig_s),
                   &sig_struct_len) == NULL ||
        sig_struct_len < SIG_ED25519_TOTALBYTES) {
        exit_msg("base64 conversion failed - was an actual signature given?");
    }
    free(sig_s);
    if (memcmp(sig_struct->sig_alg, SIGALG_HASHED, sizeof sig_struct->sig_alg) == 0) {
        *format = SIGFMT_ED25519_PREHASH;
    } else if (key_alg(sig_struct->sig_alg) == KEYALG_SLHDSA) {
        *format = SIGFMT_SLHDSA;
    } else {
        *format = SIGFMT_ED25519;
    }
    if (sig_struct_len !=
        (*format == SIGFMT_SLHDSA ? SIG_SLHDSA_TOTALBYTES : SIG_ED25519_TOTALBYTES)) {
        exit_msg("The signature is truncated or damaged");
    }
    if (fgets(trusted_comment, (int) trusted_comment_maxlen, fp) == NULL) {
        exit_msg("Trusted comment not present");
    }
    if (strncmp(trusted_comment, TRUSTED_COMMENT_PREFIX, (sizeof TRUSTED_COMMENT_PREFIX) - 1U) !=
        0) {
        exit_msg(
            "Trusted signature comment should start with "
            "\"" TRUSTED_COMMENT_PREFIX "\"");
    }
    memmove(trusted_comment,
            trusted_comment + sizeof TRUSTED_COMMENT_PREFIX - 1U,
            strlen(trusted_comment + sizeof TRUSTED_COMMENT_PREFIX - 1U) + 1U);
    if (trim(trusted_comment) == 0 && !feof(fp)) {
        exit_msg("Trusted comment too long");
    }
    if (is_printable(trusted_comment) == 0) {
        exit_msg("Signature file contains unprintable characters");
    }
    if (*format == SIGFMT_SLHDSA) {
        /* The signature already covers the trusted comment */
        xfclose(fp);
        return sig_struct;
    }
    global_sig_s_size = B64_MAX_LEN_FROM_BIN_LEN(crypto_sign_BYTES) + 2U;
    global_sig_s      = xmalloc(global_sig_s_size);
    if (fgets(global_sig_s, (int) global_sig_s_size, fp) == NULL) {
        exit_msg("Error while reading the signature file");
    }
    trim(global_sig_s);
    xfclose(fp);
    if (b64_to_bin(global_sig, global_sig_s, crypto_sign_BYTES, strlen(global_sig_s),
                   &global_sig_len) == NULL ||
        global_sig_len != crypto_sign_BYTES) {
        exit_msg("base64 conversion failed - was an actual signature given?");
    }
    free(global_sig_s);

    return sig_struct;
}

static PubkeyStruct *
pubkey_load_string(const char *pubkey_s)
{
    PubkeyStruct *pubkey_struct;
    size_t        pubkey_struct_len;

    pubkey_struct = xsodium_malloc(sizeof *pubkey_struct);
    if (b64_to_bin((unsigned char *) (void *) pubkey_struct, pubkey_s, sizeof *pubkey_struct,
                   strlen(pubkey_s), &pubkey_struct_len) == NULL ||
        pubkey_struct_len != sizeof *pubkey_struct) {
        exit_msg("base64 conversion failed - was an actual public key given?");
    }
    (void) key_alg(pubkey_struct->sig_alg);

    return pubkey_struct;
}

static PubkeyStruct *
pubkey_load_file(const char *pk_file)
{
    char          pk_comment[COMMENTMAXBYTES];
    PubkeyStruct *pubkey_struct;
    FILE         *fp;
    char         *pubkey_s = NULL;
    size_t        pubkey_s_size;

    if ((fp = fopen(pk_file, "r")) == NULL) {
        exit_err(pk_file);
    }
    if (fgets(pk_comment, (int) sizeof pk_comment, fp) == NULL) {
        exit_msg("Error while loading the public key file");
    }
    pubkey_s_size = B64_MAX_LEN_FROM_BIN_LEN(sizeof *pubkey_struct) + 2U;
    pubkey_s      = xmalloc(pubkey_s_size);
    if (fgets(pubkey_s, (int) pubkey_s_size, fp) == NULL) {
        exit_msg("Error while loading the public key file");
    }
    trim(pubkey_s);
    xfclose(fp);
    pubkey_struct = pubkey_load_string(pubkey_s);
    free(pubkey_s);

    return pubkey_struct;
}

static PubkeyStruct *
pubkey_load(const char *pk_file, const char *pubkey_s)
{
    if (pk_file != NULL && pubkey_s != NULL) {
        exit_msg("A public key cannot be provided both inline and as a file");
    }
    if (pubkey_s != NULL) {
        return pubkey_load_string(pubkey_s);
    } else if (pk_file != NULL) {
        return pubkey_load_file(pk_file);
    }
    exit_msg("A public key is required");
}

#ifndef VERIFY_ONLY
static void
seckey_compute_chk(unsigned char chk[crypto_generichash_BYTES], const SeckeyStruct *seckey_struct)
{
    crypto_generichash_state hs;

    crypto_generichash_init(&hs, NULL, 0U, sizeof seckey_struct->keynum_sk.chk);
    crypto_generichash_update(&hs, seckey_struct->sig_alg, sizeof seckey_struct->sig_alg);
    crypto_generichash_update(&hs, seckey_struct->keynum_sk.keynum,
                              sizeof seckey_struct->keynum_sk.keynum);
    crypto_generichash_update(&hs, seckey_struct->keynum_sk.sk, sizeof seckey_struct->keynum_sk.sk);
    crypto_generichash_final(&hs, chk, sizeof seckey_struct->keynum_sk.chk);
}

static void
decrypt_key(SeckeyStruct *const seckey_struct, unsigned char chk[crypto_generichash_BYTES],
            const char *sk_file)
{
    char          *pwd          = xsodium_malloc(PASSWORDMAXBYTES);
    const uint64_t kdf_memlimit = le64_load(seckey_struct->kdf_memlimit_le);
    char          *prompt;
    unsigned char *stream;

    if (kdf_memlimit < 1024U || kdf_memlimit > (uint64_t) SIZE_MAX) {
        exit_msg("The secret key can't be decrypted - The file may be damaged");
    }
    if (asprintf(&prompt, "Password (%s): ", sk_file) < 0 || prompt == NULL) {
        exit_err("asprintf()");
    }
    if (get_password(pwd, PASSWORDMAXBYTES, prompt) != 0) {
        exit_msg("get_password()");
    }
    free(prompt);
    printf("Deriving a key from the password and decrypting the secret key... ");
    fflush(stdout);
    stream = xsodium_malloc(sizeof seckey_struct->keynum_sk);
    if (crypto_pwhash_scryptsalsa208sha256(
            stream, sizeof seckey_struct->keynum_sk, pwd, strlen(pwd), seckey_struct->kdf_salt,
            le64_load(seckey_struct->kdf_opslimit_le), kdf_memlimit) != 0) {
        exit_err("Unable to complete key derivation - This probably means out of memory");
    }
    sodium_free(pwd);
    xor_buf((unsigned char *) (void *) &seckey_struct->keynum_sk, stream,
            sizeof seckey_struct->keynum_sk);
    sodium_free(stream);
    puts("done\n");
    seckey_compute_chk(chk, seckey_struct);
    if (memcmp(chk, seckey_struct->keynum_sk.chk, crypto_generichash_BYTES) != 0) {
        exit_msg("Wrong password for that key");
    }
    sodium_memzero(chk, crypto_generichash_BYTES);
}

static void
encrypt_key(SeckeyStruct *const seckey_struct, const char *sk_file)
{
    char          *pwd  = xsodium_malloc(PASSWORDMAXBYTES);
    char          *pwd2 = xsodium_malloc(PASSWORDMAXBYTES);
    unsigned char *stream;
    unsigned long  kdf_memlimit;
    unsigned long  kdf_opslimit;

    printf("Please enter a password to protect %s.\n\n", sk_file);
    if (get_password(pwd, PASSWORDMAXBYTES, "Password: ") != 0 ||
        get_password(pwd2, PASSWORDMAXBYTES, "Password (one more time): ") != 0) {
        exit_msg("get_password()");
    }
    if (strcmp(pwd, pwd2) != 0) {
        exit_msg("Passwords don't match");
    }
    printf("Deriving a key from the password in order to encrypt the secret key... ");
    fflush(stdout);
    stream = xsodium_malloc(sizeof seckey_struct->keynum_sk);
    randombytes_buf(seckey_struct->kdf_salt, sizeof seckey_struct->kdf_salt);
    kdf_opslimit = crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_SENSITIVE;
    kdf_memlimit = crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_SENSITIVE;

    while (crypto_pwhash_scryptsalsa208sha256(stream, sizeof seckey_struct->keynum_sk, pwd,
                                              strlen(pwd), seckey_struct->kdf_salt, kdf_opslimit,
                                              kdf_memlimit) != 0) {
        kdf_opslimit /= 2;
        kdf_memlimit /= 2;
        if (kdf_opslimit < crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_MIN ||
            kdf_memlimit < crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_MIN) {
            exit_err("Unable to complete key derivation - More memory would be needed");
        }
    }
    sodium_free(pwd);
    sodium_free(pwd2);
    if (kdf_memlimit < crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_SENSITIVE) {
        fprintf(stderr,
                "Warning: due to limited memory the KDF used less "
                "memory than the default\n");
    }
    le64_store(seckey_struct->kdf_opslimit_le, kdf_opslimit);
    le64_store(seckey_struct->kdf_memlimit_le, kdf_memlimit);
    seckey_compute_chk(seckey_struct->keynum_sk.chk, seckey_struct);
    xor_buf((unsigned char *) (void *) &seckey_struct->keynum_sk, stream,
            sizeof seckey_struct->keynum_sk);
    sodium_free(stream);
    puts("done\n");
}

static SeckeyStruct *
seckey_load_file(const char *sk_file, char *const sk_comment_line, int ed25519)
{
    char          sk_comment_line_buf[COMMENTMAXBYTES];
    SeckeyStruct *seckey_struct;
    FILE         *fp;
    char         *seckey_s;
    size_t        seckey_s_size;
    size_t        seckey_struct_len;

    if ((fp = fopen(sk_file, "r")) == NULL) {
        exit_err(sk_file);
    }
    if (fgets(sk_comment_line_buf, (int) sizeof sk_comment_line_buf, fp) == NULL) {
        exit_msg("Error while loading the secret key file");
    }
    if (sk_comment_line != NULL) {
        memcpy(sk_comment_line, sk_comment_line_buf, sizeof sk_comment_line_buf);
    }
    sodium_memzero(sk_comment_line_buf, sizeof sk_comment_line_buf);
    seckey_s_size = B64_MAX_LEN_FROM_BIN_LEN(sizeof *seckey_struct) + 2U;
    seckey_s      = xsodium_malloc(seckey_s_size);
    seckey_struct = xsodium_malloc(sizeof *seckey_struct);
    if (fgets(seckey_s, (int) seckey_s_size, fp) == NULL) {
        exit_msg("Error while loading the secret key file");
    }
    trim(seckey_s);
    xfclose(fp);
    if (b64_to_bin((unsigned char *) (void *) seckey_struct, seckey_s, sizeof *seckey_struct,
                   strlen(seckey_s), &seckey_struct_len) == NULL ||
        seckey_struct_len != sizeof *seckey_struct) {
        exit_msg("base64 conversion failed - was an actual secret key given?");
    }
    sodium_free(seckey_s);
    if (key_alg(seckey_struct->sig_alg) == KEYALG_SLHDSA && ed25519 != 0) {
        exit_msg("-E and -l require an Ed25519 key, but this is an SLH-DSA key");
    }
    if (memcmp(seckey_struct->chk_alg, CHKALG, sizeof seckey_struct->chk_alg) != 0) {
        exit_msg("Unsupported checksum function");
    }
    if (memcmp(seckey_struct->kdf_alg, KDFALG, sizeof seckey_struct->kdf_alg) != 0 &&
        memcmp(seckey_struct->kdf_alg, KDFNONE, sizeof seckey_struct->kdf_alg) != 0) {
        exit_msg("Unsupported key derivation function");
    }
    return seckey_struct;
}

static void
seckey_unlock(SeckeyStruct *const seckey_struct, const char *sk_file)
{
    unsigned char chk[crypto_generichash_BYTES];

    if (memcmp(seckey_struct->kdf_alg, KDFALG, sizeof seckey_struct->kdf_alg) == 0) {
        decrypt_key(seckey_struct, chk, sk_file);
    } else if (key_alg(seckey_struct->sig_alg) == KEYALG_SLHDSA) {
        /* Old Ed25519 keys without a password don't have a checksum */
        seckey_compute_chk(chk, seckey_struct);
        if (memcmp(chk, seckey_struct->keynum_sk.chk, crypto_generichash_BYTES) != 0) {
            exit_msg("The secret key is damaged");
        }
    }
}
#endif

static int
verify_detached(SigFormat format, const unsigned char *sig, const unsigned char *message,
                size_t message_len, const unsigned char *pk)
{
    if (format == SIGFMT_SLHDSA) {
        return slhdsa_verify_detached_ctx(sig, slhdsa_BYTES, message, message_len, SLHDSA_CTX,
                                          SLHDSA_CTXLEN, pk);
    }
    return crypto_sign_verify_detached(sig, message, message_len, pk);
}

static int
verify(PubkeyStruct *pubkey_struct, const char *message_file, const char *sig_file, int quiet,
       int output, int allow_legacy, int hint_ed25519)
{
    char           trusted_comment[TRUSTEDCOMMENTMAXBYTES];
    unsigned char  global_sig[crypto_sign_BYTES];
    FILE          *info_fp    = stdout;
    FILE          *message_fp = NULL;
    unsigned char *sig_and_trusted_comment;
    SigStruct     *sig_struct;
    unsigned char *message;
    size_t         message_len;
    size_t         trusted_comment_len;
    SigFormat      format;

    if (output != 0) {
        info_fp = stderr;
    }
    sig_struct = sig_load(sig_file, global_sig, &format, trusted_comment, sizeof trusted_comment);
    if (format == SIGFMT_ED25519 && allow_legacy == 0) {
        if (quiet == 0) {
            fprintf(stderr, "Legacy (non-prehashed) signature found\n");
        }
        exit(1);
    }
    if ((format == SIGFMT_SLHDSA) != (key_alg(pubkey_struct->sig_alg) == KEYALG_SLHDSA)) {
        if (quiet == 0) {
            fprintf(stderr, "%s is an %s signature, but the public key is an %s key\n", sig_file,
                    format == SIGFMT_SLHDSA ? "SLH-DSA" : "Ed25519",
                    format == SIGFMT_SLHDSA ? "Ed25519" : "SLH-DSA");
            if (format != SIGFMT_SLHDSA && hint_ed25519 != 0) {
                fprintf(stderr, "Try again with -p " SIG_DEFAULT_PKFILE "\n");
            }
        }
        exit(1);
    }
    if (memcmp(sig_struct->keynum, pubkey_struct->keynum_pk.keynum, sizeof sig_struct->keynum) !=
        0) {
        fprintf(stderr,
                "Signature key id in %s is %016" PRIX64
                "\n"
                "but the key id in the public key is %016" PRIX64 "\n",
                sig_file, le64_load(sig_struct->keynum),
                le64_load(pubkey_struct->keynum_pk.keynum));
        exit(1);
    }
    /*
     * -o must not reopen the path, which may point to a different file by now.
     * Legacy signatures print the bytes they verified, other formats read the same open file again.
     */
    message = message_load(&message_len, message_file, format, trusted_comment,
                           output != 0 ? &message_fp : NULL);
    if (verify_detached(format, sig_struct->sig, message, message_len,
                        pubkey_struct->keynum_pk.pk) != 0) {
        if (quiet == 0) {
            fprintf(stderr, "Signature verification failed\n");
        }
        exit(1);
    }

    if (format != SIGFMT_SLHDSA) {
        trusted_comment_len     = strlen(trusted_comment);
        sig_and_trusted_comment = xmalloc(crypto_sign_BYTES + trusted_comment_len);
        memcpy(sig_and_trusted_comment, sig_struct->sig, crypto_sign_BYTES);
        memcpy(sig_and_trusted_comment + crypto_sign_BYTES, trusted_comment, trusted_comment_len);
        if (crypto_sign_verify_detached(global_sig, sig_and_trusted_comment,
                                        crypto_sign_BYTES + trusted_comment_len,
                                        pubkey_struct->keynum_pk.pk) != 0) {
            if (quiet == 0) {
                fprintf(stderr, "Comment signature verification failed\n");
            }
            exit(1);
        }
        free(sig_and_trusted_comment);
    }
    sodium_free(pubkey_struct);
    free(sig_struct);
    if (quiet == 0) {
        fprintf(info_fp,
                "Signature and comment signature verified\n"
                "Trusted comment: %s\n",
                trusted_comment);
    } else if (quiet == 2) {
        fprintf(info_fp, "%s\n", trusted_comment);
    }
    if (output != 0 && format == SIGFMT_ED25519 &&
        (fwrite(message, 1U, message_len, stdout) != message_len || fflush(stdout) != 0)) {
        exit_err(message_file);
    }
    if (message_fp != NULL && output_file(message_fp, message_file) != 0) {
        exit(2);
    }
    free(message);
    return 0;
}

static char *
append_sig_suffix(const char *message_file, KeyAlg alg)
{
    const char *suffix = alg == KEYALG_SLHDSA ? SIG_SUFFIX2 : SIG_SUFFIX;
    char       *sig_file;

    if (asprintf(&sig_file, "%s%s", message_file, suffix) < 0 || sig_file == NULL) {
        exit_err("asprintf()");
    }
    return sig_file;
}

#ifndef VERIFY_ONLY
static char *
default_trusted_comment(const char *message_file, int hashed)
{
    char  *ret;
    time_t ts = time(NULL);

    if (asprintf(&ret, "timestamp:%lu\tfile:%s%s", (unsigned long) ts, file_basename(message_file),
                 hashed == 0 ? "" : "\thashed") < 0 ||
        ret == NULL) {
        exit_err("asprintf()");
    }
    return ret;
}

static void
sign(SeckeyStruct *seckey_struct, PubkeyStruct *pubkey_struct, const char *message_file,
     const char *sig_file, const char *comment, const char *trusted_comment, int legacy)
{
    unsigned char  global_sig[crypto_sign_BYTES];
    unsigned char  rnd[slhdsa_RNDBYTES];
    SigStruct      sig_struct;
    FILE          *fp;
    unsigned char *message;
    unsigned char *sig_and_trusted_comment = NULL;
    char          *tmp_trusted_comment     = NULL;
    size_t         trusted_comment_len;
    size_t         message_len;
    const char    *sig_alg = SIGALG_HASHED;
    SigFormat      format  = SIGFMT_ED25519_PREHASH;
    int            ret;

    if (key_alg(seckey_struct->sig_alg) == KEYALG_SLHDSA) {
        sig_alg = SIGALG_SLHDSA;
        format  = SIGFMT_SLHDSA;
    } else if (legacy != 0) {
        sig_alg = SIGALG;
        format  = SIGFMT_ED25519;
    }
    if (trusted_comment == NULL || *trusted_comment == 0) {
        tmp_trusted_comment = default_trusted_comment(message_file, format != SIGFMT_ED25519);
        trusted_comment     = tmp_trusted_comment;
    }
    trusted_comment_len = strlen(trusted_comment);
    if (is_printable(trusted_comment) == 0) {
        exit_msg("The trusted comment must be a line of printable text - Use -t to change it");
    }
    if (trusted_comment_len > TRUSTEDCOMMENTMAXBYTES - sizeof TRUSTED_COMMENT_PREFIX - 2U) {
        exit_msg("Trusted comment too long");
    }
    message = message_load(&message_len, message_file, format, trusted_comment, NULL);
    memcpy(sig_struct.sig_alg, sig_alg, sizeof sig_struct.sig_alg);
    memcpy(sig_struct.keynum, seckey_struct->keynum_sk.keynum, sizeof sig_struct.keynum);
    if (format == SIGFMT_SLHDSA) {
        randombytes_buf(rnd, sizeof rnd);
        ret = slhdsa_sign_detached_ctx(sig_struct.sig, message, message_len, SLHDSA_CTX,
                                       SLHDSA_CTXLEN, seckey_struct->keynum_sk.sk, rnd);
    } else {
        ret = crypto_sign_detached(sig_struct.sig, NULL, message, message_len,
                                   seckey_struct->keynum_sk.sk);

        sig_and_trusted_comment = xmalloc(crypto_sign_BYTES + trusted_comment_len);
        memcpy(sig_and_trusted_comment, sig_struct.sig, crypto_sign_BYTES);
        memcpy(sig_and_trusted_comment + crypto_sign_BYTES, trusted_comment, trusted_comment_len);
        ret |= crypto_sign_detached(global_sig, NULL, sig_and_trusted_comment,
                                    crypto_sign_BYTES + trusted_comment_len,
                                    seckey_struct->keynum_sk.sk);
    }
    if (ret != 0) {
        exit_msg("Unable to compute a signature");
    }
    if (pubkey_struct != NULL &&
        (memcmp(pubkey_struct->keynum_pk.keynum, seckey_struct->keynum_sk.keynum, KEYNUMBYTES) !=
             0 ||
         verify_detached(format, sig_struct.sig, message, message_len,
                         pubkey_struct->keynum_pk.pk) != 0 ||
         (format != SIGFMT_SLHDSA &&
          crypto_sign_verify_detached(global_sig, sig_and_trusted_comment,
                                      crypto_sign_BYTES + trusted_comment_len,
                                      pubkey_struct->keynum_pk.pk) != 0))) {
        exit_msg("Verification would fail with the given public key");
    }
    free(message);
    if ((fp = fopen(sig_file, "w")) == NULL) {
        exit_err(sig_file);
    }
    xfprintf(fp, "%s%s\n", COMMENT_PREFIX, comment);
    xfput_b64(fp, (unsigned char *) (void *) &sig_struct,
              format == SIGFMT_SLHDSA ? SIG_SLHDSA_TOTALBYTES : SIG_ED25519_TOTALBYTES);
    xfprintf(fp, "%s%s\n", TRUSTED_COMMENT_PREFIX, trusted_comment);
    if (format != SIGFMT_SLHDSA) {
        xfput_b64(fp, (unsigned char *) (void *) &global_sig, sizeof global_sig);
    }
    xfclose(fp);
    free(sig_and_trusted_comment);
    free(tmp_trusted_comment);
}

static int
sign_all(SeckeyStruct *seckey_struct, PubkeyStruct *pubkey_struct, const char *message_file,
         const char *additional_files[], int additional_count, const char *sig_file,
         const char *comment, const char *trusted_comment, int legacy)
{
    char *additional_sig_file;
    int   i;

    sign(seckey_struct, pubkey_struct, message_file, sig_file, comment, trusted_comment, legacy);
    for (i = 0; i < additional_count; i++) {
        additional_sig_file =
            append_sig_suffix(additional_files[i], key_alg(seckey_struct->sig_alg));
        sign(seckey_struct, pubkey_struct, additional_files[i], additional_sig_file, comment,
             trusted_comment, legacy);
        free(additional_sig_file);
    }
    sodium_free(seckey_struct);
    sodium_free(pubkey_struct);

    return 0;
}

static void
abort_on_existing_key_file(const char *file)
{
    FILE *fp;
    int   exists = 0;

    if ((fp = fopen(file, "r")) != NULL) {
        exists = 1;
        fclose(fp);
    }
    if (exists != 0) {
        fprintf(stderr,
                "Key generation aborted:\n"
                "%s already exists.\n\n"
                "If you really want to overwrite the existing key pair, add the -f switch to \n"
                "force this operation.\n",
                file);
        exit(1);
    }
}

static void
abort_on_existing_key_files(const char *pk_file, const char *sk_file, int force)
{
    if (force == 0) {
        abort_on_existing_key_file(pk_file);
        abort_on_existing_key_file(sk_file);
    }
}

static void
write_pk_file(const char *pk_file, const PubkeyStruct *pubkey_struct)
{
    FILE *fp;

    if ((fp = fopen(pk_file, "w")) == NULL) {
        exit_err(pk_file);
    }
    xfprintf(fp, COMMENT_PREFIX "%s public key %016" PRIX64 "\n",
             key_alg(pubkey_struct->sig_alg) == KEYALG_SLHDSA ? "minisign2" : "minisign",
             le64_load(pubkey_struct->keynum_pk.keynum));
    xfput_b64(fp, (const unsigned char *) (const void *) pubkey_struct, sizeof *pubkey_struct);
    xfclose(fp);
}

static int
generate(KeyAlg alg, const char *pk_file, const char *sk_file, const char *comment, int force,
         int unencrypted_key, int sk_file_is_default)
{
    const char   *sig_alg       = alg == KEYALG_SLHDSA ? SIGALG_SLHDSA : SIGALG;
    SeckeyStruct *seckey_struct = xsodium_malloc(sizeof(SeckeyStruct));
    PubkeyStruct *pubkey_struct = xsodium_malloc(sizeof(PubkeyStruct));
    FILE         *fp;
    unsigned char seed[slhdsa_SEEDBYTES];

    abort_on_existing_key_files(pk_file, sk_file, force);
    memset(seckey_struct, 0, sizeof(SeckeyStruct));
    randombytes_buf(seckey_struct->keynum_sk.keynum, sizeof seckey_struct->keynum_sk.keynum);
    if (alg == KEYALG_SLHDSA) {
        randombytes_buf(seed, sizeof seed);
        if (slhdsa_seed_keypair(pubkey_struct->keynum_pk.pk, seckey_struct->keynum_sk.sk, seed) !=
            0) {
            exit_msg("Unable to create a key pair");
        }
        sodium_memzero(seed, sizeof seed);
    } else {
        crypto_sign_keypair(pubkey_struct->keynum_pk.pk, seckey_struct->keynum_sk.sk);
    }
    memcpy(seckey_struct->sig_alg, sig_alg, sizeof seckey_struct->sig_alg);
    memcpy(seckey_struct->kdf_alg, unencrypted_key ? KDFNONE : KDFALG,
           sizeof seckey_struct->kdf_alg);
    memcpy(seckey_struct->chk_alg, CHKALG, sizeof seckey_struct->chk_alg);
    memcpy(pubkey_struct->keynum_pk.keynum, seckey_struct->keynum_sk.keynum,
           sizeof pubkey_struct->keynum_pk.keynum);
    memcpy(pubkey_struct->sig_alg, sig_alg, sizeof pubkey_struct->sig_alg);
    if (unencrypted_key == 0) {
        encrypt_key(seckey_struct, sk_file);
    } else {
        seckey_compute_chk(seckey_struct->keynum_sk.chk, seckey_struct);
    }
    abort_on_existing_key_files(pk_file, sk_file, force);
    if (basedir_create_useronly(sk_file) != 0) {
        fprintf(stderr, "Warning: you may have to create the parent directory\n");
    }
    if ((fp = fopen_create_useronly(sk_file)) == NULL) {
        exit_err(sk_file);
    }
    xfprintf(fp, "%s%s\n", COMMENT_PREFIX, comment);
    xfput_b64(fp, (unsigned char *) (void *) seckey_struct, sizeof *seckey_struct);
    xfclose(fp);
    sodium_free(seckey_struct);

    write_pk_file(pk_file, pubkey_struct);

    printf("The secret key was saved as %s - Keep it secret!\n", sk_file);
    printf("The public key was saved as %s - That one can be public.\n\n", pk_file);
    puts("Files signed using this key pair can be verified with the following command:\n");
    printf("minisign -Vm <file> -P ");
    xfput_b64(stdout, (unsigned char *) (void *) pubkey_struct, sizeof *pubkey_struct);
    puts("");
    sodium_free(pubkey_struct);
    if (alg == KEYALG_SLHDSA) {
        puts("minisign 0.12 and earlier can't verify signatures made with this key pair.");
        if (sk_file_is_default != 0) {
            puts(
                "If you also have an Ed25519 key (minisign.key), you can still use it with -E.\n"
                "Without -E, minisign2.key is used by default.");
        }
        puts("");
    }

    return 0;
}

static int
recreate_pk(const char *pk_file, const char *sk_file, int force, int ed25519)
{
    SeckeyStruct *seckey_struct;
    PubkeyStruct  pubkey_struct;

    seckey_struct = seckey_load_file(sk_file, NULL, ed25519);
    if (pk_file == NULL) {
        pk_file = key_alg(seckey_struct->sig_alg) == KEYALG_SLHDSA ? SIG_DEFAULT_PKFILE2
                                                                   : SIG_DEFAULT_PKFILE;
    }
    if (force == 0) {
        abort_on_existing_key_file(pk_file);
    }
    seckey_unlock(seckey_struct, sk_file);
    memcpy(pubkey_struct.sig_alg, seckey_struct->sig_alg, sizeof pubkey_struct.sig_alg);
    memcpy(pubkey_struct.keynum_pk.keynum, seckey_struct->keynum_sk.keynum,
           sizeof pubkey_struct.keynum_pk.keynum);
    /* Ed25519 and SLH-DSA secret keys both end with the public key */
    assert(sizeof seckey_struct->keynum_sk.sk > crypto_sign_PUBLICKEYBYTES);
    memcpy(pubkey_struct.keynum_pk.pk,
           seckey_struct->keynum_sk.sk + (sizeof seckey_struct->keynum_sk.sk) -
               crypto_sign_PUBLICKEYBYTES,
           sizeof pubkey_struct.keynum_pk.pk);
    sodium_free(seckey_struct);

    write_pk_file(pk_file, &pubkey_struct);

    return 0;
}

static int
update_password(const char *sk_file, int unencrypted_key, int ed25519)
{
    SeckeyStruct *seckey_struct;
    char         *sk_comment_line;
    FILE         *fp;

    if (unencrypted_key != 0) {
        printf("Key encryption for [%s] is going to be removed.\n", sk_file);
    }
    sk_comment_line = xsodium_malloc(COMMENTMAXBYTES);
    seckey_struct   = seckey_load_file(sk_file, sk_comment_line, ed25519);
    seckey_unlock(seckey_struct, sk_file);
    memcpy(seckey_struct->kdf_alg, unencrypted_key ? KDFNONE : KDFALG,
           sizeof seckey_struct->kdf_alg);
    if (unencrypted_key == 0) {
        encrypt_key(seckey_struct, sk_file);
    }
    if ((fp = fopen(sk_file, "r+")) == NULL) {
        exit_err(sk_file);
    }
    trim(sk_comment_line);
    xfprintf(fp, "%s\n", sk_comment_line);
    sodium_free(sk_comment_line);
    xfput_b64(fp, (unsigned char *) (void *) seckey_struct, sizeof *seckey_struct);
    xfclose(fp);
    sodium_free(seckey_struct);

    if (unencrypted_key == 0) {
        puts("Password updated.");
    } else {
        puts("Password removed.");
    }
    return 0;
}

#endif

#ifndef VERIFY_ONLY
static char *
sig_config_dir(void)
{
    const char *config_dir_env;
    char       *config_dir;
    char       *home_dir;

    config_dir = NULL;
    if ((config_dir_env = getenv(SIG_DEFAULT_CONFIG_DIR_ENV_VAR)) != NULL) {
        config_dir = xstrdup(config_dir_env);
    } else if ((home_dir = get_home_dir()) != NULL) {
        if (asprintf(&config_dir, "%s%c%s", home_dir, DIR_SEP, SIG_DEFAULT_CONFIG_DIR) < 0 ||
            config_dir == NULL) {
            exit_err("asprintf()");
        }
        free(home_dir);
    }
    return config_dir;
}

static char *
sig_default_skfile(const char *name)
{
    char *config_dir;
    char *skfile;

    if ((config_dir = sig_config_dir()) == NULL) {
        skfile = xstrdup(name);
        return skfile;
    }
    if (asprintf(&skfile, "%s%c%s", config_dir, DIR_SEP, name) < 0 || skfile == NULL) {
        exit_err("asprintf()");
    }
    free(config_dir);

    return skfile;
}
#endif

int
main(int argc, char **argv)
{
    const char *pk_file = NULL;
#ifndef VERIFY_ONLY
    char         *sk_file = NULL;
    char         *legacy_sk_file;
    SeckeyStruct *seckey_struct;
#endif
    char       *sig_file     = NULL;
    const char *message_file = NULL;
    char       *ed25519_sig_file;
#ifndef VERIFY_ONLY
    const char *comment = NULL;
#endif
    const char *pubkey_s = NULL;
#ifndef VERIFY_ONLY
    const char *trusted_comment = NULL;
#endif
    unsigned char opt_seen[16] = { 0 };
    int           opt_flag;
    int           ret    = 0;
    int           quiet  = 0;
    int           output = 0;
#ifndef VERIFY_ONLY
    int force              = 0;
    int sk_file_is_default = 0;
#endif
    int allow_legacy = 1;
    int hint_ed25519 = 0;
#ifndef VERIFY_ONLY
    int ed25519         = 0;
    int sign_legacy     = 0;
    int unencrypted_key = 0;
#endif
    Action        action        = ACTION_NONE;
    PubkeyStruct *pubkey_struct = NULL;

    while ((opt_flag = getopt(argc, argv, getopt_options)) != -1) {
        switch (opt_flag) {
#ifndef VERIFY_ONLY
        case 'G':
            if (action != ACTION_NONE && action != ACTION_GENERATE) {
                usage();
            }
            action = ACTION_GENERATE;
            break;
        case 'S':
            if (action != ACTION_NONE && action != ACTION_SIGN) {
                usage();
            }
            action = ACTION_SIGN;
            break;
        case 'C':
            if (action != ACTION_NONE && action != ACTION_UPDATE_PASSWORD) {
                usage();
            }
            action = ACTION_UPDATE_PASSWORD;
            break;
        case 'R':
            if (action != ACTION_NONE && action != ACTION_RECREATE_PK) {
                usage();
            }
            action = ACTION_RECREATE_PK;
            break;
#endif
        case 'V':
            if (action != ACTION_NONE && action != ACTION_VERIFY) {
                usage();
            }
            action = ACTION_VERIFY;
            break;
#ifndef VERIFY_ONLY
        case 'E':
            ed25519 = 1;
            break;
        case 'c':
            comment = optarg;
            break;
        case 'f':
            force = 1;
            break;
#endif
        case 'h':
            usage();
        case 'H':
            allow_legacy = 0;
            break;
#ifndef VERIFY_ONLY
        case 'l':
            sign_legacy = 1;
            break;
#endif
        case 'm':
            message_file = optarg;
            break;
        case 'o':
            output = 1;
            break;
        case 'p':
            pk_file = optarg;
            break;
        case 'P':
            pubkey_s = optarg;
            break;
        case 'q':
            quiet = 1;
            break;
        case 'Q':
            quiet = 2;
            break;
#ifndef VERIFY_ONLY
        case 's':
            free(sk_file);
            sk_file = xstrdup(optarg);
            break;
        case 't':
            trusted_comment = optarg;
            break;
        case 'W':
            unencrypted_key = 1;
            break;
#endif
        case 'x':
            free(sig_file);
            sig_file = xstrdup(optarg);
            break;
        case 'v':
            puts(VERSION_STRING);
            return 0;
        case '?':
            usage();
        }
        if (opt_flag > 0 && opt_flag < (int) sizeof opt_seen * 8) {
            if ((opt_seen[opt_flag / 8] & (1U << (opt_flag & 7))) != 0) {
                fprintf(stderr, "Duplicate option: -- %c\n\n", opt_flag);
                usage();
            }
            opt_seen[opt_flag / 8] |= 1U << (opt_flag & 7);
        }
    }
    if (sodium_init() != 0) {
        fprintf(stderr, "Unable to initialize the Sodium library\n");
        return 2;
    }
#ifndef VERIFY_ONLY
    if (comment != NULL && (strpbrk(comment, "\r\n") != NULL ||
                            strlen(comment) > COMMENTMAXBYTES - sizeof COMMENT_PREFIX - 2U)) {
        exit_msg("The untrusted comment must be a single line of up to 1002 bytes");
    }
    if (ed25519 != 0 &&
        (action == ACTION_VERIFY || (action != ACTION_GENERATE && sk_file != NULL))) {
        exit_msg("-E can only be used with -G, or with -S, -R and -C without -s");
    }
    if (action == ACTION_SIGN && sign_legacy != 0) {
        ed25519 = 1;
    }
    if (sk_file == NULL && action != ACTION_VERIFY) {
        sk_file_is_default = 1;
        sk_file            = sig_default_skfile(SIG_DEFAULT_SKFILE2);
        legacy_sk_file     = sig_default_skfile(SIG_DEFAULT_SKFILE);
        if (ed25519 != 0 || (action != ACTION_GENERATE && file_is_missing(sk_file) &&
                             !file_is_missing(legacy_sk_file))) {
            free(sk_file);
            sk_file = legacy_sk_file;
        } else {
            free(legacy_sk_file);
        }
    }
#endif
    switch (action) {
#ifndef VERIFY_ONLY
    case ACTION_GENERATE:
        if (comment == NULL || *comment == 0) {
            comment = ed25519 != 0 ? SECRETKEY_DEFAULT_COMMENT : SECRETKEY_DEFAULT_COMMENT2;
        }
        if (pk_file == NULL) {
            pk_file = ed25519 != 0 ? SIG_DEFAULT_PKFILE : SIG_DEFAULT_PKFILE2;
        }
        ret = generate(ed25519 != 0 ? KEYALG_ED25519 : KEYALG_SLHDSA, pk_file, sk_file, comment,
                       force, unencrypted_key, sk_file_is_default);
        break;
    case ACTION_SIGN:
        if (message_file == NULL) {
            usage();
        }
        seckey_struct = seckey_load_file(sk_file, NULL, ed25519);
        if (pk_file != NULL || pubkey_s != NULL) {
            pubkey_struct = pubkey_load(pk_file, pubkey_s);
            if (key_alg(pubkey_struct->sig_alg) != key_alg(seckey_struct->sig_alg)) {
                exit_msg("Verification would fail with the given public key");
            }
        }
        seckey_unlock(seckey_struct, sk_file);
        if (sig_file == NULL || *sig_file == 0) {
            free(sig_file);
            sig_file = append_sig_suffix(message_file, key_alg(seckey_struct->sig_alg));
        }
        if (comment == NULL || *comment == 0) {
            comment = key_alg(seckey_struct->sig_alg) == KEYALG_SLHDSA ? DEFAULT_COMMENT2
                                                                       : DEFAULT_COMMENT;
        }
        ret = sign_all(seckey_struct, pubkey_struct, message_file, (const char **) &argv[optind],
                       argc - optind, sig_file, comment, trusted_comment, sign_legacy);
        break;
    case ACTION_RECREATE_PK:
        ret = recreate_pk(pk_file, sk_file, force, ed25519);
        break;
    case ACTION_UPDATE_PASSWORD:
        ret = update_password(sk_file, unencrypted_key, ed25519);
        break;
#endif
    case ACTION_VERIFY:
        if (message_file == NULL) {
            usage();
        }
        if (pk_file == NULL && pubkey_s == NULL) {
            if (file_is_missing(SIG_DEFAULT_PKFILE2) && !file_is_missing(SIG_DEFAULT_PKFILE)) {
                pk_file = SIG_DEFAULT_PKFILE;
            } else {
                pk_file      = SIG_DEFAULT_PKFILE2;
                hint_ed25519 = quiet == 0 && access(SIG_DEFAULT_PKFILE, F_OK) == 0;
            }
        }
        pubkey_struct = pubkey_load(pk_file, pubkey_s);
        if (sig_file == NULL || *sig_file == 0) {
            free(sig_file);
            sig_file = append_sig_suffix(message_file, key_alg(pubkey_struct->sig_alg));
            if (hint_ed25519 != 0 && file_is_missing(sig_file)) {
                ed25519_sig_file = append_sig_suffix(message_file, KEYALG_ED25519);
                if (access(ed25519_sig_file, F_OK) == 0) {
                    fprintf(stderr,
                            "To verify %s's Ed25519 signature, add -p " SIG_DEFAULT_PKFILE "\n",
                            message_file);
                }
                free(ed25519_sig_file);
            }
        }
        ret = verify(pubkey_struct, message_file, sig_file, quiet, output, allow_legacy,
                     hint_ed25519);
        break;
    default:
        usage();
    }
#ifndef VERIFY_ONLY
    free(sk_file);
#endif
    free(sig_file);

    return ret;
}
