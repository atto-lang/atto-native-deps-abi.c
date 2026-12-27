#include <stdlib.h>
__attribute__((constructor)) static void loaded(void) { _Exit(99); }
