#include "internal.h"
#include <openssl/ssl.h>
#include <zlib.h>

int main(void) {
    return cmake_internal_helper() - 4;
}
