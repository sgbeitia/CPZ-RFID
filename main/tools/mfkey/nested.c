// nested.c — MIFARE Classic "nested" key recovery solver.
//
// Recovers an unknown sector key from one or more *nested* authentication
// nonces captured by the reader after it authenticated to a sector whose key
// is already known. In a nested authentication the tag transmits its nonce
// ENCRYPTED with the keystream of the target-sector cipher, together with the
// per-byte parity bits (which leak keystream information). Given the plaintext
// nonce `nt` (known for static-nonce cards, or predicted from the PRNG anchor
// for weak-random-nonce cards) and the encrypted nonce `nt_enc`, the first 32
// keystream bits are ks1 = nt ^ nt_enc, and crapto1's lfsr_recovery32() yields
// the candidate cipher states; the parity bits (and, when available, a second
// nonce) disambiguate down to the key.
//
// This complements mfkey32v2/mfkey64: it needs NO reader↔card sniff and NO
// PN532Killer — just the M5 NFC CAP acting as a reader that already holds one
// key to the card.
//
// CLI:
//   nested <uid> <nt> <nt_enc> <par>            (single nonce, parity-filtered)
//   nested <uid> <nt> <nt_enc> <par> <nt2> <nt_enc2> <par2>   (two nonces)
//   nested --selftest
//
//   uid     : 4-byte UID (hex, big-endian as used in authentication)
//   nt      : plaintext tag nonce for this nested auth (hex)
//   nt_enc  : encrypted tag nonce as received (hex)
//   par     : 4 parity bits, one per nonce byte, bit i = byte i (0..15)
//
// On success prints:  Found Key: [aabbccddeeff]
// (same format mfkey32v2/mfkey64 use, so the app's parser picks it up.)

#define __STDC_FORMAT_MACROS
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crapto1/crapto1.h"
#include "util_posix.h"

// ── crypto1 stepper, byte-for-byte identical to the on-device Crypto1Local in
//    nfc_spi_device.hpp, so the parity/encryption convention matches exactly. ──
typedef struct {
    uint32_t odd;
    uint32_t even;
} C1;

static uint8_t c1_evenparity32(uint32_t v) { return (uint8_t)__builtin_parity(v); }
static uint8_t c1_oddparity8(uint8_t x)    { return (uint8_t)(!__builtin_parity((unsigned)x)); }

static void c1_init(C1 *s, uint64_t key48) {
    s->odd = 0;
    s->even = 0;
    for (int bit = 47; bit > 0; bit -= 2) {
        s->odd  = (s->odd  << 1) | (uint32_t)((key48 >> (((bit - 1) ^ 7))) & 1ULL);
        s->even = (s->even << 1) | (uint32_t)((key48 >> ((bit ^ 7)))       & 1ULL);
    }
}

static uint8_t c1_filter(const C1 *s) {
    uint32_t f = 0;
    f |= (0x000F22C0u >> (s->odd & 0x0F))        & 0x10;
    f |= (0x0006C9C0u >> ((s->odd >> 4) & 0x0F)) & 0x08;
    f |= (0x0003C8B0u >> ((s->odd >> 8) & 0x0F)) & 0x04;
    f |= (0x0001E458u >> ((s->odd >> 12) & 0x0F))& 0x02;
    f |= (0x0000D938u >> ((s->odd >> 16) & 0x0F))& 0x01;
    return (uint8_t)((0xEC57E80Au >> f) & 1);
}

static bool c1_step(C1 *s, bool in, bool enc) {
    uint8_t out_bit = c1_filter(s);
    uint32_t fb = enc ? (uint32_t)out_bit : 0u;
    fb ^= in ? 1u : 0u;
    fb ^= (s->odd  & 0x0029CE5Cu);
    fb ^= (s->even & 0x00870804u);
    s->even = ((s->even << 1) & 0x00FFFFFFu) | c1_evenparity32(fb);
    uint32_t prev_odd = s->odd;
    s->odd = s->even;
    s->even = prev_odd;
    return out_bit != 0;
}

static uint8_t c1_parity_ks_bit(const C1 *s) { return c1_filter(s); }

// Encode a nested tag nonce exactly as the ST25R3916 reader path observes it:
// nt_enc = nt ^ ks(uid^nt), and par[i] = ks_parity_bit_i ^ oddparity8(nt_byte_i).
static void tag_encode_nonce(uint64_t key, uint32_t uid, uint32_t nt,
                             uint32_t *nt_enc, uint8_t *par4) {
    C1 s;
    c1_init(&s, key);
    const uint32_t in = uid ^ nt;
    uint32_t ks = 0;
    uint8_t par = 0;
    for (int i = 0; i < 4; ++i) {
        uint8_t ks_byte = 0;
        for (int b = 0; b < 8; ++b) {
            // Big-endian bit index within the 32-bit word for byte i, bit b.
            uint8_t bitidx = (uint8_t)(i * 8 + b);
            bool in_bit = ((in >> (bitidx ^ 24)) & 1u) != 0;
            if (c1_step(&s, in_bit, false)) ks_byte |= (uint8_t)(1u << b);
        }
        // Reassemble ks in the same BE layout used for nt.
        // ks_byte bit b corresponds to word bit (i*8+b)^24.
        for (int b = 0; b < 8; ++b) {
            if (ks_byte & (1u << b)) ks |= (1u << (((i * 8 + b)) ^ 24));
        }
        uint8_t nt_byte = (uint8_t)((nt >> (24 - 8 * i)) & 0xFF);
        par |= (uint8_t)(((c1_parity_ks_bit(&s) ^ c1_oddparity8(nt_byte)) & 1u) << i);
    }
    *nt_enc = nt ^ ks;
    *par4 = par;
}

// Verify a candidate key reproduces the observed (nt_enc, par) for nonce nt.
static bool key_matches(uint64_t key, uint32_t uid, uint32_t nt,
                        uint32_t nt_enc, uint8_t par4) {
    uint32_t e = 0;
    uint8_t p = 0;
    tag_encode_nonce(key, uid, nt, &e, &p);
    return e == nt_enc && p == par4;
}

// Recover candidate keys for one nested nonce (known plaintext nt), filtered by
// parity. Fills keys[] (caller-sized), returns the count.
static size_t recover_candidates_opt(uint32_t uid, uint32_t nt, uint32_t nt_enc,
                                     uint8_t par4, bool use_parity,
                                     uint64_t *keys, size_t max_keys) {
    size_t n = 0;
    const uint32_t ks1 = nt ^ nt_enc;
    struct Crypto1State *s = lfsr_recovery32(ks1, uid ^ nt);
    if (!s) return 0;
    for (struct Crypto1State *t = s; (t->odd | t->even) && n < max_keys; ++t) {
        struct Crypto1State tmp = *t;
        // ks1 was generated while absorbing uid^nt from the freshly-keyed
        // cipher, so rolling that word back yields the raw 48-bit key state.
        lfsr_rollback_word(&tmp, uid ^ nt, 0);
        uint64_t key = 0;
        crypto1_get_lfsr(&tmp, &key);
        if (!use_parity || key_matches(key, uid, nt, nt_enc, par4)) keys[n++] = key;
    }
    free(s);
    return n;
}

static size_t recover_candidates(uint32_t uid, uint32_t nt, uint32_t nt_enc,
                                 uint8_t par4, uint64_t *keys, size_t max_keys) {
    return recover_candidates_opt(uid, nt, nt_enc, par4, true, keys, max_keys);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x < y) ? -1 : (x > y) ? 1 : 0;
}

// Windowed recovery: the plaintext nonce is nt = prng_successor(anchor, d) for
// some unknown true distance near `d_hint` (within ±W). The device cannot read
// the plaintext nonce of an unknown sector, so it supplies an anchor (a known
// plaintext nonce from the same PRNG timeline) and a calibrated distance.
#define NESTED_MAXW 24            // widest half-window the solver will search
#define NESTED_CANDMAX (1 << 17)  // per-distance candidate buffer for one nonce

// Full nested solve from two independent nonces, each given as an anchor whose
// PRNG successor at some unknown true distance (near d_hint, within ±W) is the
// plaintext nonce.
//
// Rather than materialising a candidate set for every distance of BOTH nonces
// (O(W^2) memory, and a fixed per-set cap that can silently truncate the true
// key), we stream nonce A: for each assumed A-distance we parity-recover its
// candidate keys and immediately test each against nonce B across B's whole
// window. A key is kept only if it reproduces (encB, parB) at some B-distance.
// This needs one small candidate buffer, never truncates the decisive set, and
// lets the window be wide enough to absorb real PRNG-timing jitter. Any residual
// ties are confirmed on the device by a real authentication.
static size_t nested_solve(uint32_t uid,
                           uint32_t anchorA, uint32_t encA, uint8_t parA,
                           uint32_t anchorB, uint32_t encB, uint8_t parB,
                           int d_hint, int W, uint64_t *out, size_t max_out) {
    if (W > NESTED_MAXW) W = NESTED_MAXW;
    int d0 = d_hint - W; if (d0 < 0) d0 = 0;
    const int dmax = d_hint + W;

    // Precompute nonce B's plaintext candidates across its window.
    uint32_t ntB[2 * NESTED_MAXW + 1];
    int nb = 0;
    for (int dB = d0; dB <= dmax; ++dB) ntB[nb++] = prng_successor(anchorB, (uint32_t)dB);

    static uint64_t candsA[NESTED_CANDMAX];
    static uint64_t found[8192];
    size_t nf = 0;

    for (int dA = d0; dA <= dmax && nf < 8192; ++dA) {
        const uint32_t ntA = prng_successor(anchorA, (uint32_t)dA);
        const size_t na = recover_candidates_opt(uid, ntA, encA, parA, true,
                                                  candsA, NESTED_CANDMAX);
        for (size_t i = 0; i < na && nf < 8192; ++i) {
            const uint64_t key = candsA[i];
            for (int ib = 0; ib < nb; ++ib) {
                if (key_matches(key, uid, ntB[ib], encB, parB)) {
                    found[nf++] = key;
                    break;
                }
            }
        }
    }
    // Dedupe (the true key appears once per A-distance it survives).
    if (nf > 1) {
        qsort(found, nf, sizeof(uint64_t), cmp_u64);
        size_t w = 1;
        for (size_t i = 1; i < nf; ++i) if (found[i] != found[w - 1]) found[w++] = found[i];
        nf = w;
    }
    size_t n = (nf < max_out) ? nf : max_out;
    for (size_t i = 0; i < n; ++i) out[i] = found[i];
    return n;
}

static int run_selftest(void) {
    // A spread of keys/uids/nonces; for each, encode a nested nonce and check
    // the solver recovers the key (single-nonce parity-filtered, and two-nonce).
    const uint64_t keys[] = {
        0xFFFFFFFFFFFFULL, 0x000000000000ULL, 0xA0A1A2A3A4A5ULL,
        0xD3F7D3F7D3F7ULL, 0x1234567890ABULL, 0xBADC0FFEE0DDULL,
    };
    const uint32_t uids[] = {0x01020304u, 0xDEADBEEFu, 0xCAFEBABEu};
    const uint32_t nts[]  = {0x01200145u, 0x5C4A6B21u, 0x9A7F0011u};

    int total = 0, ok = 0;
    uint64_t cand[1 << 17];
    for (size_t ki = 0; ki < sizeof(keys)/sizeof(keys[0]); ++ki) {
        for (size_t ui = 0; ui < sizeof(uids)/sizeof(uids[0]); ++ui) {
            for (size_t ni = 0; ni < sizeof(nts)/sizeof(nts[0]); ++ni) {
                const uint64_t key = keys[ki];
                const uint32_t uid = uids[ui];
                const uint32_t nt  = nts[ni];
                uint32_t nt_enc = 0; uint8_t par = 0;
                tag_encode_nonce(key, uid, nt, &nt_enc, &par);

                // Single nonce (static-nonce card style): parity must pick the key.
                size_t n = recover_candidates(uid, nt, nt_enc, par, cand, 1 << 17);
                bool found = false;
                for (size_t i = 0; i < n; ++i) if (cand[i] == key) { found = true; break; }
                ++total; if (found) ++ok;
                if (!found) {
                    printf("  selftest MISS key=%012" PRIx64 " uid=%08x nt=%08x (cands=%zu)\n",
                           key, uid, nt, n);
                }
            }
        }
    }
    printf("selftest (single-nonce, key among candidates): %d/%d\n", ok, total);

    // Windowed two-nonce test: simulate the on-device calibrated-distance flow.
    // Two nested auths with distinct anchors; the true distance jitters around a
    // hint (independently per nonce, including the window edges), and the window
    // search must still isolate the key down to a handful the device can confirm
    // by authentication. Sweeps several (d_hint, W, true-offset) configurations.
    struct { int d_hint, W, offA, offB; } cfgs[] = {
        {20, 4, +4, -4},   // true distance exactly on both window edges
        {20, 4, -4, +4},   // opposite edges
        {12, 8, +8, -7},   // wider window, near both edges
        { 6, 8, -6, +5},   // hint near zero (d0 clamps at 0)
    };
    // A representative subset of keys/uids (the full cross-product is covered by
    // the single-nonce test above); keep a few distinct uids, since the parity
    // filter's candidate counts are uid-dependent.
    const uint64_t wkeys[] = {0xFFFFFFFFFFFFULL, 0x000000000000ULL, 0xA0A1A2A3A4A5ULL};
    const uint32_t wuids[] = {0x01020304u, 0xDEADBEEFu};
    int wtotal = 0, wok = 0, wtight = 0;
    for (size_t ci = 0; ci < sizeof(cfgs)/sizeof(cfgs[0]); ++ci) {
        const int d_hint = cfgs[ci].d_hint, W = cfgs[ci].W;
        const int true_da = d_hint + cfgs[ci].offA;
        const int true_db = d_hint + cfgs[ci].offB;
        for (size_t ki = 0; ki < sizeof(wkeys)/sizeof(wkeys[0]); ++ki) {
            for (size_t ui = 0; ui < sizeof(wuids)/sizeof(wuids[0]); ++ui) {
                const uint64_t key = wkeys[ki];
                const uint32_t uid = wuids[ui];
                const uint32_t anchorA = 0x11223344u ^ (uint32_t)(ki * 2654435761u + ui + ci * 131u);
                const uint32_t anchorB = 0x55667788u ^ (uint32_t)(ki * 40503u + ui * 7u + ci * 17u);
                const uint32_t ntA = prng_successor(anchorA, (uint32_t)true_da);
                const uint32_t ntB = prng_successor(anchorB, (uint32_t)true_db);
                uint32_t encA = 0, encB = 0; uint8_t parA = 0, parB = 0;
                tag_encode_nonce(key, uid, ntA, &encA, &parA);
                tag_encode_nonce(key, uid, ntB, &encB, &parB);

                uint64_t res[64];
                size_t nres = nested_solve(uid, anchorA, encA, parA, anchorB, encB, parB,
                                           d_hint, W, res, 64);
                bool has_key = false;
                for (size_t r = 0; r < nres; ++r) if (res[r] == key) { has_key = true; break; }
                bool good = has_key && nres <= 8;
                ++wtotal; if (good) ++wok; if (has_key && nres == 1) ++wtight;
                if (!good) printf("  window MISS key=%012" PRIx64 " uid=%08x d=%d W=%d (nres=%zu has_key=%d)\n",
                                  key, uid, d_hint, W, nres, (int)has_key);
            }
        }
    }
    printf("selftest (windowed two-nonce, key in <=8 candidates): %d/%d  (unique: %d)\n",
           wok, wtotal, wtight);

    return (ok == total && wok == wtotal) ? 0 : 2;
}

int main(int argc, char *argv[]) {
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        return run_selftest();
    }

    // Windowed anchor mode (what the M5 NFC CAP produces): the plaintext nonce
    // is prng_successor(anchor, d) with d near a calibrated hint.
    //   nested --win <uid> <anchorA> <encA> <parA> <anchorB> <encB> <parB> <d> <W>
    if (argc == 12 && strcmp(argv[1], "--win") == 0) {
        uint32_t uid = 0, anA = 0, encA = 0, parA = 0, anB = 0, encB = 0, parB = 0;
        int d = 0, W = 0;
        sscanf(argv[2], "%x", &uid);
        sscanf(argv[3], "%x", &anA); sscanf(argv[4], "%x", &encA); sscanf(argv[5], "%x", &parA);
        sscanf(argv[6], "%x", &anB); sscanf(argv[7], "%x", &encB); sscanf(argv[8], "%x", &parB);
        sscanf(argv[9], "%d", &d);   sscanf(argv[10], "%d", &W);
        uint8_t pA = (uint8_t)(parA & 0x0F), pB = (uint8_t)(parB & 0x0F);
        uint64_t res[64];
        size_t nres = nested_solve(uid, anA, encA, pA, anB, encB, pB, d, W, res, 64);
        if (nres == 1) { printf("Found Key: [%012" PRIx64 "]\n", res[0]); return 0; }
        if (nres == 0) { printf("No key found\n"); return 2; }
        printf("%zu candidate keys (ambiguous)\n", nres);
        for (size_t k = 0; k < nres && k < 16; ++k)
            printf("Candidate Key: [%012" PRIx64 "]\n", res[k]);
        return 3;
    }

    if (argc != 5 && argc != 8) {
        printf("MIFARE Classic nested key recovery\n");
        printf("syntax: %s <uid> <nt> <nt_enc> <par> [<nt2> <nt_enc2> <par2>]\n", argv[0]);
        printf("        %s --win <uid> <anchorA> <encA> <parA> <anchorB> <encB> <parB> <d> <W>\n", argv[0]);
        printf("        %s --selftest\n", argv[0]);
        return 1;
    }

    uint32_t uid = 0, nt = 0, nt_enc = 0, par = 0;
    sscanf(argv[1], "%x", &uid);
    sscanf(argv[2], "%x", &nt);
    sscanf(argv[3], "%x", &nt_enc);
    sscanf(argv[4], "%x", &par);

    static uint64_t cand[1 << 17];
    size_t n = recover_candidates(uid, nt, nt_enc, (uint8_t)(par & 0x0F), cand, 1 << 17);

    if (argc == 8) {
        // Second nonce intersection for extra confidence / disambiguation.
        uint32_t nt2 = 0, nt_enc2 = 0, par2 = 0;
        sscanf(argv[5], "%x", &nt2);
        sscanf(argv[6], "%x", &nt_enc2);
        sscanf(argv[7], "%x", &par2);
        static uint64_t cand2[1 << 17];
        size_t n2 = recover_candidates(uid, nt2, nt_enc2, (uint8_t)(par2 & 0x0F), cand2, 1 << 17);
        // Intersect.
        size_t m = 0;
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = 0; j < n2; ++j) {
                if (cand[i] == cand2[j]) { cand[m++] = cand[i]; break; }
            }
        }
        n = m;
    }

    if (n == 0) {
        printf("No key found\n");
        return 2;
    }
    if (n == 1) {
        printf("Found Key: [%012" PRIx64 "]\n", cand[0]);
        return 0;
    }
    // Multiple candidates survive (e.g. single static nonce without enough
    // parity discrimination): print them so the caller can confirm by auth.
    printf("%zu candidate keys:\n", n);
    for (size_t i = 0; i < n && i < 32; ++i) {
        printf("Candidate Key: [%012" PRIx64 "]\n", cand[i]);
    }
    return 0;
}
