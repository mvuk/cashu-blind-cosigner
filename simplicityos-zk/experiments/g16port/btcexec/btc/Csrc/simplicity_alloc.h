#ifndef SIMPLICITY_SIMPLICITY_ALLOC_H
#define SIMPLICITY_SIMPLICITY_ALLOC_H
#include <stdlib.h>
extern void* rust_malloc(size_t size);
extern void* rust_calloc(size_t num, size_t size);
extern void rust_free(void* ptr);
#define simplicity_malloc rust_malloc
#define simplicity_calloc rust_calloc
#define simplicity_free rust_free
#endif
