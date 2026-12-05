
#ifndef MINISIGN_H
#    define MINISIGN_H 1

#    define COMMENTMAXBYTES                1024
#    define KEYNUMBYTES                    8
#    define PASSWORDMAXBYTES               1024
#    define TRUSTEDCOMMENTMAXBYTES         8192
#    define SIGALG                         "Ed"
#    define SIGALG_HASHED                  "ED"
#    define SIGALG_SLHDSA                  "SL"
#    define SLHDSA_CTX                     "minisign"
#    define SLHDSA_CTXLEN                  (sizeof SLHDSA_CTX - 1U)
#    define KDFALG                         "Sc"
#    define KDFNONE                        "\0\0"
#    define CHKALG                         "B2"
#    define COMMENT_PREFIX                 "untrusted comment: "
#    define DEFAULT_COMMENT                "signature from minisign secret key"
#    define DEFAULT_COMMENT2               "signature from minisign2 secret key"
#    define SECRETKEY_DEFAULT_COMMENT      "minisign encrypted secret key"
#    define SECRETKEY_DEFAULT_COMMENT2     "minisign2 encrypted secret key"
#    define TRUSTED_COMMENT_PREFIX         "trusted comment: "
#    define SIG_DEFAULT_CONFIG_DIR         ".minisign"
#    define SIG_DEFAULT_CONFIG_DIR_ENV_VAR "MINISIGN_CONFIG_DIR"
#    define SIG_DEFAULT_PKFILE             "minisign.pub"
#    define SIG_DEFAULT_PKFILE2            "minisign2.pub"
#    define SIG_DEFAULT_SKFILE             "minisign.key"
#    define SIG_DEFAULT_SKFILE2            "minisign2.key"
#    define SIG_SUFFIX                     ".minisig"
#    define SIG_SUFFIX2                    ".minisig2"
#    define VERSION_STRING                 "minisign 2.0.0"

typedef struct KeynumSK_ {
    unsigned char keynum[KEYNUMBYTES];
    unsigned char sk[crypto_sign_SECRETKEYBYTES];
    unsigned char chk[crypto_generichash_BYTES];
} KeynumSK;

typedef struct KeynumPK_ {
    unsigned char keynum[KEYNUMBYTES];
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
} KeynumPK;

#    if crypto_sign_SECRETKEYBYTES != slhdsa_SECRETKEYBYTES || \
        crypto_sign_PUBLICKEYBYTES != slhdsa_PUBLICKEYBYTES
#        error Ed25519 and SLH-DSA keys are stored in the same structures
#    endif

typedef struct SeckeyStruct_ {
    unsigned char sig_alg[2];
    unsigned char kdf_alg[2];
    unsigned char chk_alg[2];
    unsigned char kdf_salt[crypto_pwhash_scryptsalsa208sha256_SALTBYTES];
    unsigned char kdf_opslimit_le[8];
    unsigned char kdf_memlimit_le[8];
    KeynumSK      keynum_sk;
} SeckeyStruct;

typedef struct PubkeyStruct_ {
    unsigned char sig_alg[2];
    KeynumPK      keynum_pk;
} PubkeyStruct;

typedef struct SigStruct_ {
    unsigned char sig_alg[2];
    unsigned char keynum[KEYNUMBYTES];
    unsigned char sig[slhdsa_BYTES];
} SigStruct;

#    define SIG_ED25519_TOTALBYTES (2U + KEYNUMBYTES + crypto_sign_BYTES)
#    define SIG_SLHDSA_TOTALBYTES  (2U + KEYNUMBYTES + slhdsa_BYTES)

typedef enum KeyAlg_ { KEYALG_ED25519, KEYALG_SLHDSA } KeyAlg;

typedef enum SigFormat_ { SIGFMT_ED25519, SIGFMT_ED25519_PREHASH, SIGFMT_SLHDSA } SigFormat;

typedef enum Action_ {
    ACTION_NONE,
    ACTION_GENERATE,
    ACTION_SIGN,
    ACTION_VERIFY,
    ACTION_RECREATE_PK,
    ACTION_UPDATE_PASSWORD
} Action;

#endif
