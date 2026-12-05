const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const Blake2b = crypto.hash.blake2.Blake2b512;
const Ed25519 = crypto.sign.Ed25519;
const scrypt = crypto.pwhash.scrypt;

fn randomBytes(buf: []u8) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    io.randomSecure(buf) catch @panic("CSPRNG unavailable");
}

fn bytes(pnt: ?[*]const u8, len: c_ulonglong) []const u8 {
    return if (len == 0) &.{} else pnt.?[0..@intCast(len)];
}

export fn sodium_init() c_int {
    return 0;
}

export fn sodium_memzero(pnt: ?[*]u8, len: usize) void {
    if (len > 0) crypto.secureZero(u8, pnt.?[0..len]);
}

export fn randombytes_buf(buf: [*]u8, len: usize) void {
    randomBytes(buf[0..len]);
}

const malloc_header_len = 16;

export fn sodium_malloc(len: usize) ?[*]u8 {
    const base: [*]u8 = @ptrCast(std.c.malloc(malloc_header_len +| len) orelse return null);
    mem.writeInt(usize, base[0..@sizeOf(usize)], len, .native);
    return base + malloc_header_len;
}

export fn sodium_free(pnt: ?[*]u8) void {
    const data = pnt orelse return;
    const base = data - malloc_header_len;
    crypto.secureZero(u8, data[0..mem.readInt(usize, base[0..@sizeOf(usize)], .native)]);
    std.c.free(base);
}

export fn crypto_pwhash_scryptsalsa208sha256(
    out: [*]u8,
    outlen: c_ulonglong,
    passwd: [*]const u8,
    passwdlen: c_ulonglong,
    salt: *const [32]u8,
    opslimit: c_ulonglong,
    memlimit: usize,
) c_int {
    if (memlimit < 1024) return -1;
    const params: scrypt.Params = .fromLimits(opslimit, memlimit);
    if (params.r * params.p > std.math.maxInt(u30) / 128) return -1;
    scrypt.kdf(
        std.heap.c_allocator,
        out[0..@intCast(outlen)],
        passwd[0..@intCast(passwdlen)],
        salt,
        params,
    ) catch return -1;
    return 0;
}

const GenericHashState = [512]u8;

fn blake2b(state: *GenericHashState) *Blake2b {
    comptime std.debug.assert(@sizeOf(Blake2b) + @alignOf(Blake2b) - 1 <= @sizeOf(GenericHashState));
    return @ptrFromInt(mem.alignForward(usize, @intFromPtr(state), @alignOf(Blake2b)));
}

export fn crypto_generichash_init(
    state: *GenericHashState,
    key: ?[*]const u8,
    keylen: usize,
    outlen: usize,
) c_int {
    if (outlen == 0 or outlen > Blake2b.digest_length or keylen > Blake2b.key_length_max) return -1;
    blake2b(state).* = .init(.{
        .key = if (key) |k| k[0..keylen] else null,
        .expected_out_bits = outlen * 8,
    });
    return 0;
}

export fn crypto_generichash_update(state: *GenericHashState, in: ?[*]const u8, inlen: c_ulonglong) c_int {
    blake2b(state).update(bytes(in, inlen));
    return 0;
}

export fn crypto_generichash_final(state: *GenericHashState, out: [*]u8, outlen: usize) c_int {
    defer crypto.secureZero(u8, state);
    if (outlen > Blake2b.digest_length) return -1;
    var h = blake2b(state).finalResult();
    defer crypto.secureZero(u8, &h);
    @memcpy(out[0..outlen], h[0..outlen]);
    return 0;
}

export fn crypto_sign_keypair(pk: *[32]u8, sk: *[64]u8) c_int {
    var seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
    defer crypto.secureZero(u8, &seed);
    randomBytes(&seed);
    var kp = Ed25519.KeyPair.generateDeterministic(seed) catch return -1;
    defer crypto.secureZero(u8, mem.asBytes(&kp));
    pk.* = kp.public_key.toBytes();
    sk.* = kp.secret_key.toBytes();
    return 0;
}

export fn crypto_sign_detached(
    sig: *[64]u8,
    siglen_p: ?*c_ulonglong,
    m: ?[*]const u8,
    mlen: c_ulonglong,
    sk: *const [64]u8,
) c_int {
    var kp = Ed25519.KeyPair.fromSecretKey(.{ .bytes = sk.* }) catch return -1;
    defer crypto.secureZero(u8, mem.asBytes(&kp));

    var noise: [Ed25519.noise_length]u8 = undefined;
    randomBytes(&noise);
    sig.* = (kp.sign(bytes(m, mlen), noise) catch return -1).toBytes();
    if (siglen_p) |siglen| siglen.* = sig.len;
    return 0;
}

export fn crypto_sign_verify_detached(
    sig: *const [64]u8,
    m: ?[*]const u8,
    mlen: c_ulonglong,
    pk: *const [32]u8,
) c_int {
    const public_key = Ed25519.PublicKey.fromBytes(pk.*) catch return -1;
    Ed25519.Signature.fromBytes(sig.*).verifyStrict(bytes(m, mlen), public_key) catch return -1;
    return 0;
}
