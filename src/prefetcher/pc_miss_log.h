/* pc_miss_log.h -- CSE220 Lab4 Part A: per-PC miss logging (analysis only).
 *
 * Enable at runtime by setting env var PC_MISS_LOG=1 before running Scarab.
 * Writes <output_dir>/pc_miss.log with one line per demand-load miss:
 *   D <pc> <vaddr> <p>  DCACHE miss (full virtual address of the load);
 *                       p = PC of the in-flight load that produced this load's
 *                       address register (0 if none / already retired)
 *   M <pc> <line_addr>  MLC (L2) miss
 *   I <retired_insts>   written once at exit (for MPKI)
 * All numbers are hex except the instruction count (decimal).
 * This does NOT change simulated behavior.
 */
#ifndef __PC_MISS_LOG_H__
#define __PC_MISS_LOG_H__

#include "globals/global_types.h"

struct Op_struct;
void pc_miss_log_dcache(struct Op_struct* op);
void pc_miss_log_mlc(Addr pc, Addr line_addr);

#endif
