/*
 * nonces2bs - convert a CPZ-RFID ".nonces" capture into the text format that
 * aczid's solve_bs (bitsliced Crypto-1 hardnested cracker) expects.
 *
 * Input (produced on-device by the RFID app's hardnested collector):
 *     # comment lines start with '#'
 *     uid=064cb89b        <- key=value metadata lines (ignored here)
 *     block=11
 *     keytype=A
 *     nonces=2500
 *     1a2b3c4d 5          <- data: <nt_enc hex, up to 8 digits> <par hex nibble>
 *     ...
 *   where par bit i (i=0 is the MSB byte of nt_enc) is the parity bit the card
 *   transmitted for nonce byte i, exactly as the ST25R reader path decoded it.
 *
 * Output (one nonce per line, 4 tokens, solve_bs "%02x%c " format):
 *     <byte0><m> <byte1><m> <byte2><m> <byte3><m>
 *   byte0 = MSB of nt_enc; m is '!' on a parity error, else a space.
 *
 * The mapping (nt_enc big-endian bytes; stored parity = complement of the
 * transmitted bit) was validated end-to-end: solve_bs recovers a known key
 * from synthetic captures produced with this exact encoding.
 *
 * Copyright (c) 2025 CPZ-RFID contributors. MIT License.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    FILE *f = stdin;
    if (argc > 1 && strcmp(argv[1], "-") != 0) {
        f = fopen(argv[1], "r");
        if (!f) { fprintf(stderr, "nonces2bs: cannot open %s\n", argv[1]); return 1; }
    }
    char line[256];
    unsigned long count = 0;
    while (fgets(line, sizeof(line), f)) {
        /* skip comments, blanks and key=value metadata */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == '\0') continue;
        if (strchr(p, '=')) continue;
        unsigned int ne = 0, par = 0;
        if (sscanf(p, "%x %x", &ne, &par) != 2) continue;
        for (int t = 0; t < 4; t++) {
            uint8_t byte = (uint8_t)((ne >> (24 - 8 * t)) & 0xff);
            uint8_t P    = (uint8_t)((par >> t) & 1);          /* transmitted parity bit */
            uint8_t stored = (uint8_t)(P ^ 1);                 /* solve_bs stores ~P */
            int bang = stored ^ (__builtin_popcount(byte) & 1);
            printf("%02x%s ", byte, bang ? "!" : " ");
        }
        printf("\n");
        count++;
    }
    if (f != stdin) fclose(f);
    fprintf(stderr, "nonces2bs: wrote %lu nonces\n", count);
    return count ? 0 : 2;
}
