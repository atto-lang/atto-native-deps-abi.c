#ifndef ATTO_PRIVATE_LOADER_H
#define ATTO_PRIVATE_LOADER_H
#include "atto/native/abi.h"

/* Private Linux helper API. The bound query is borrowed only for the
   callback's dynamic extent. Never expose it to a guest or another thread. */
typedef int32_t (*atto_loaded_fn)(const atto_grant_v1 *, const char *, void *);
int32_t atto_with_module(const atto_grant_v1 *, const char *, atto_loaded_fn, void *);
#endif
