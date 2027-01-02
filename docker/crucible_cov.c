#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define CRUCIBLE_COV_MAP_SIZE 65536

static uint8_t *cov_map = NULL;
static uint32_t next_guard = 0;

__attribute__((constructor)) static void crucible_cov_init(void) {
  const char *path = getenv("CRUCIBLE_COV_SHM");
  if (path == NULL || path[0] == '\0') {
    return;
  }
  int fd = open(path, O_RDWR);
  if (fd < 0) {
    return;
  }
  void *mem = mmap(NULL, CRUCIBLE_COV_MAP_SIZE, PROT_READ | PROT_WRITE,
                   MAP_SHARED, fd, 0);
  close(fd);
  if (mem == MAP_FAILED) {
    return;
  }
  cov_map = (uint8_t *)mem;
}

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
  if (start == stop || *start) {
    return;
  }
  for (uint32_t *x = start; x < stop; x++) {
    *x = 1 + (next_guard++ % 65535);
  }
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
  if (cov_map != NULL && guard != NULL && *guard != 0) {
    cov_map[*guard & 0xFFFF] = 1;
  }
}
