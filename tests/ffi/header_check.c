/* The header compiles alone as C99 with every warning an error. */
#include "fn_dsa.h"

int header_check(void);

int header_check(void) {
    return falcon_signature_size(FALCON_LOGN_512) == FALCON512_SIGNATURE_SIZE ? FALCON_OK : FALCON_ERROR_INVALID_ARGUMENT;
}
