// The header compiles alone as C++11 with every warning an error.
#include "fn_dsa.h"

int header_check_cpp();

int header_check_cpp() {
    return falcon_signature_size(FALCON_LOGN_1024) == FALCON1024_SIGNATURE_SIZE ? FALCON_OK : FALCON_ERROR_INVALID_ARGUMENT;
}
