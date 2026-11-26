#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
DIR *opendir(const char *name) {
static DIR *(*original_opendir)(const char *);
if (!original_opendir) original_opendir = dlsym(RTLD_NEXT, "opendir");
return original_opendir(name);
}
