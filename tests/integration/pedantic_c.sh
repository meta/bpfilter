#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

set -eux
set -o pipefail

_BUILD_DIR=${BUILD_DIR:?}
_GEN_INC_DIR=${GEN_INC_DIR:?}
_LIB_INC_DIR=${LIB_INC_DIR:?}

# If GEN_INC_DIR points to a file, use its parent directory
if [ -f "${_GEN_INC_DIR}" ]; then
    _GEN_INC_DIR=$(dirname $(dirname "${_GEN_INC_DIR}"))
fi

HEADERS=$(find ${_LIB_INC_DIR} -type f -name "*.h" -exec realpath --relative-to ${_LIB_INC_DIR} {} \;)

# Start with version.h as it's not in the source folder
INCLUDES="#include <bpfilter/version.h>"

for header in $(find ${_LIB_INC_DIR} -type f -name "*.h" -exec realpath --relative-to ${_LIB_INC_DIR} {} \; | sort); do
    INCLUDES="${INCLUDES}\n#include <${header}>"
done

# The compiler only checks a macro when it is expanded, so expand
# bf_vector_foreach() to check it too.
MAIN="int main(void) {"
MAIN="${MAIN}\n    bf_vector vec = bf_vector_default(sizeof(int));"
MAIN="${MAIN}\n    bf_vector_foreach (&vec, elem) { (void)elem; }"
MAIN="${MAIN}\n    return 0;\n}"

SRC="${INCLUDES}\n${MAIN}"

echo -e ${SRC} | gcc -x c -I"${_LIB_INC_DIR}" -I"${_GEN_INC_DIR}" -pedantic-errors -std=c17 -Werror -Wall -Wextra -c -o /dev/null -
