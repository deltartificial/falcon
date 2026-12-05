/* The conformance vectors of the Lean model (vectors/formal/lognL.txt) through the C ABI.
 *
 * Each line: name verdict plain evm reason hash_id verifying_key signature context message, hex
 * fields, "-" when empty. The ABI decodes keys of logn 9 and 10 only: there every verdict must be
 * the model's (an error counts as a rejection); for the other degrees every case is rejected
 * (the restriction modelled by `restricted` in formal/Falcon/Departures.lean). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "falcon.h"

#define FIELD_MAX 4096

static int failures = 0;

static int hex_value(char digit) {
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
    return -1;
}

/* Decode a hex field ("-" is empty) into out; returns its length, or -1. */
static long decode_field(const char *text, size_t text_len, uint8_t *out) {
    size_t index;
    if (text_len == 1 && text[0] == '-') return 0;
    if (text_len % 2 != 0 || text_len / 2 > FIELD_MAX) return -1;
    for (index = 0; index < text_len / 2; index += 1) {
        int high = hex_value(text[2 * index]);
        int low = hex_value(text[2 * index + 1]);
        if (high < 0 || low < 0) return -1;
        out[index] = (uint8_t)(high * 16 + low);
    }
    return (long)(text_len / 2);
}

static char *read_file(const char *path) {
    FILE *file = fopen(path, "rb");
    long length;
    char *text;
    if (file == NULL || fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "cannot read %s\n", path);
        exit(1);
    }
    text = malloc((size_t)length + 1);
    if (text == NULL || fread(text, 1, (size_t)length, file) != (size_t)length) {
        fprintf(stderr, "cannot read %s\n", path);
        exit(1);
    }
    text[length] = '\0';
    fclose(file);
    return text;
}

static uint8_t fields[4][FIELD_MAX];

/* Check every line of one file; returns the number of cases. */
static size_t check_file(const char *path) {
    char *text = read_file(path);
    char *line = text;
    size_t cases = 0;
    size_t accepted = 0;
    int supported = 0;
    while (*line != '\0') {
        char *end = strchr(line, '\n');
        const char *cursor = line;
        const char *token[10];
        size_t token_len[10];
        long length[4];
        unsigned long code;
        int expected;
        int status;
        int index;
        if (end == NULL) end = line + strlen(line);
        for (index = 0; index < 10; index += 1) {
            token[index] = cursor;
            token_len[index] = strcspn(cursor, " \n");
            cursor += token_len[index] + 1;
        }
        for (index = 0; index < 4; index += 1) {
            length[index] = decode_field(token[6 + index], token_len[6 + index], fields[index]);
            if (length[index] < 0) {
                fprintf(stderr, "%s: bad field in %.*s\n", path, (int)token_len[0], token[0]);
                exit(1);
            }
        }
        code = strtoul(token[5], NULL, 16);
        expected = token_len[1] == 6 && memcmp(token[1], "accept", 6) == 0;
        if (cases == 0) {
            /* The degree of the file: the header of its first key (an accepted known answer). */
            supported = length[0] > 0 && (fields[0][0] == FALCON_LOGN_512 || fields[0][0] == FALCON_LOGN_1024);
        }
        status = falcon_verify(fields[0], (size_t)length[0], fields[1], (size_t)length[1], fields[2],
                               (size_t)length[2], (uint32_t)code, fields[3], (size_t)length[3]);
        if ((status == FALCON_OK) != (supported && expected)) {
            fprintf(stderr, "%s: %.*s: expected %s, status %d\n", path, (int)token_len[0], token[0],
                    supported && expected ? "accept" : "reject", status);
            failures += 1;
        }
        if (status != FALCON_OK && status != FALCON_ERROR_INVALID_SIGNATURE && status != FALCON_ERROR_INVALID_VERIFYING_KEY &&
            status != FALCON_ERROR_CONTEXT_TOO_LONG && status != FALCON_ERROR_INVALID_MESSAGE) {
            fprintf(stderr, "%s: %.*s: unexpected status %d\n", path, (int)token_len[0], token[0], status);
            failures += 1;
        }
        cases += 1;
        accepted += (size_t)expected;
        line = *end == '\0' ? end : end + 1;
    }
    if (cases == 0 || accepted == 0) {
        fprintf(stderr, "%s: no cases\n", path);
        failures += 1;
    }
    free(text);
    return cases;
}

int main(int argc, char **argv) {
    int index;
    size_t cases = 0;
    if (argc < 2) {
        fprintf(stderr, "usage: %s vectors/formal/lognL.txt...\n", argv[0]);
        return 2;
    }
    for (index = 1; index < argc; index += 1) cases += check_file(argv[index]);
    if (failures != 0) {
        fprintf(stderr, "%d of %lu formal cases failed\n", failures, (unsigned long)cases);
        return 1;
    }
    return 0;
}
