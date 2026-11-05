/* pc_miss_log.c -- see pc_miss_log.h */
#include "prefetcher/pc_miss_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "globals/global_vars.h"

#include "general.param.h"
#include "op.h"

static FILE* log_fp = NULL;
static int log_state = -1; /* -1 = not checked yet, 0 = disabled, 1 = enabled */

static void pc_miss_log_close(void) {
  if (log_fp) {
    fprintf(log_fp, "I %llu\n", (unsigned long long)inst_count[0]);
    fclose(log_fp);
    log_fp = NULL;
  }
}

static int pc_miss_log_on(void) {
  if (log_state >= 0)
    return log_state;
  const char* env = getenv("PC_MISS_LOG");
  log_state = (env && strcmp(env, "0") != 0) ? 1 : 0;
  if (log_state) {
    char path[4096];
    snprintf(path, sizeof(path), "%s/pc_miss.log", OUTPUT_DIR);
    log_fp = fopen(path, "w");
    if (!log_fp) {
      fprintf(stderr, "pc_miss_log: cannot open %s, logging disabled\n", path);
      log_state = 0;
    } else {
      static char buf[1 << 20];
      setvbuf(log_fp, buf, _IOFBF, sizeof(buf));
      atexit(pc_miss_log_close);
    }
  }
  return log_state;
}

/* If one of the load's address-source registers was produced by another load
 * that is still in flight, return that load's PC (the "B[i]" in A[B[i]]). */
static Addr addr_producer_load_pc(Op* op) {
  for (uns ii = 0; ii < op->num_srcs && ii < op->src_info_cap; ii++) {
    Src_Info* si = &op->src_info[ii];
    if (si->type != REG_DATA_DEP || !si->op)
      continue;
    Op* src = si->op;
    if (src->unique_num != si->unique_num || src->off_path)
      continue; /* producer already retired/recycled */
    if (src->uop && src->uop->mem_type == MEM_LD)
      return src->inst->addr;
  }
  return 0;
}

void pc_miss_log_dcache(Op* op) {
  if (pc_miss_log_on())
    fprintf(log_fp, "D %llx %llx %llx\n", (unsigned long long)op->inst->addr,
            (unsigned long long)op->oracle_info.va, (unsigned long long)addr_producer_load_pc(op));
}

void pc_miss_log_mlc(Addr pc, Addr line_addr) {
  if (pc_miss_log_on())
    fprintf(log_fp, "M %llx %llx\n", (unsigned long long)pc, (unsigned long long)line_addr);
}
