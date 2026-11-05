#!/usr/bin/env python3
"""
CSE220 Lab4 Part A -- build the DCACHE and MLC Top-10 load-PC tables.

Input : pc_miss.log files written by Scarab when run with PC_MISS_LOG=1
        (see src/prefetcher/pc_miss_log.h). Each simpoint run directory holds one.
Usage : python3 analyze_misses.py <root_dir> [<root_dir> ...] [--top 10] [--out results]

Workload name = nearest ancestor directory of the log whose name is not purely
numeric (so .../gcc/12345/pc_miss.log -> "gcc"). Misses and instructions from
all simpoints of a workload are summed (unweighted).

Columns produced (matches the assignment template):
  Workload | Ranking | Load PC | Miss % | Unique addresses | MPKI | Memory access pattern
    Miss %            = misses of this PC / all load misses at that level (that workload)
    Unique addresses  = distinct 64B cache-line addresses missed by this PC
    MPKI              = misses of this PC per 1000 retired instructions
    Pattern           = first rule with > 50% of this PC's consecutive misses:
                        constant  : same line as previous miss (delta 0)
                        next_line : delta +1 line
                        stride    : most common non-zero delta (in lines, or in
                                    bytes when < 1 line apart), not +1 line
                        indirect  : address register produced by another load (A[B[i]])
                        unknown   : none of the above
"""
import argparse
import collections
import csv
import os
import sys

LINE = 64


def workload_of(path):
    d = os.path.dirname(os.path.abspath(path))
    while d and d != "/":
        name = os.path.basename(d)
        if not name.isdigit():
            return name
        d = os.path.dirname(d)
    return "unknown"


def find_logs(roots):
    logs = collections.defaultdict(list)
    for r in roots:
        if os.path.isfile(r):
            logs[workload_of(r)].append(r)
            continue
        for dp, _, fns in os.walk(r):
            if "pc_miss.log" in fns:
                p = os.path.join(dp, "pc_miss.log")
                logs[workload_of(p)].append(p)
    return logs


def pass1(files):
    """Count misses per PC at each level, and total instructions."""
    cnt = {"D": collections.Counter(), "M": collections.Counter()}
    insts = 0
    for f in files:
        file_insts = 0
        with open(f) as fh:
            for line in fh:
                t = line[0]
                if t == "D" or t == "M":
                    cnt[t][line.split(None, 2)[1]] += 1
                elif t == "I":
                    file_insts = int(line.split()[1])
        if file_insts == 0:
            print(f"  warning: {f} has no instruction count (run didn't exit cleanly?)", file=sys.stderr)
        insts += file_insts
    return cnt, insts


class PCStats:
    __slots__ = ("lines", "deltas", "fine_deltas", "n_pairs", "indirect", "n", "prev_line", "prev_addr")

    def __init__(self):
        self.lines = set()
        self.deltas = collections.Counter()      # deltas in cache lines
        self.fine_deltas = collections.Counter() # byte deltas when within the same/adjacent line
        self.n_pairs = 0
        self.indirect = 0
        self.n = 0
        self.prev_line = None
        self.prev_addr = None

    def add(self, addr, is_line_addr, producer):
        line = addr // LINE  # both D vaddrs and MLC req->addr are byte addresses
        self.n += 1
        self.lines.add(line)
        if producer:
            self.indirect += 1
        if self.prev_line is not None:
            self.n_pairs += 1
            self.deltas[line - self.prev_line] += 1
            if not is_line_addr:
                self.fine_deltas[addr - self.prev_addr] += 1
        self.prev_line, self.prev_addr = line, addr

    def reset_sequence(self):
        self.prev_line = self.prev_addr = None


def pass2(files, top):
    """Collect per-PC address sequences only for the Top-N PCs of each level."""
    st = {lvl: {pc: PCStats() for pc in top[lvl]} for lvl in top}
    dcache_dep = collections.defaultdict(lambda: [0, 0])  # pc -> [dep-on-load, total] (used for MLC)
    for f in files:
        for lvl in st:
            for s in st[lvl].values():
                s.reset_sequence()
        with open(f) as fh:
            for line in fh:
                t = line[0]
                if t == "D":
                    parts = line.split()
                    pc = parts[1]
                    prod = len(parts) > 3 and parts[3] != "0"
                    if pc in top["M"]:
                        dd = dcache_dep[pc]
                        dd[0] += prod
                        dd[1] += 1
                    s = st["D"].get(pc)
                    if s:
                        s.add(int(parts[2], 16), False, prod)
                elif t == "M":
                    parts = line.split()
                    s = st["M"].get(parts[1])
                    if s:
                        s.add(int(parts[2], 16), True, False)
    # MLC misses don't carry register info; reuse the same PC's DCACHE observation
    for pc, s in st["M"].items():
        dep, tot = dcache_dep.get(pc, (0, 0))
        s.indirect = round(s.n * dep / tot) if tot else 0
    return st


def classify(s):
    if s.n_pairs == 0:
        return "constant" if s.n >= 1 and len(s.lines) == 1 else "unknown"
    p = s.n_pairs
    if s.deltas[0] / p > 0.5:
        return "constant"
    if s.deltas[1] / p > 0.5:
        return "next_line"
    nz = [(c, d) for d, c in s.deltas.items() if d not in (0, 1)]
    if nz:
        c, d = max(nz)
        if c / p > 0.5:
            return f"stride ({d:+d} lines)"
    # sub-line strides (e.g. 8B/16B) show up mostly as delta 0/1 in lines
    if s.fine_deltas:
        fnz = [(c, d) for d, c in s.fine_deltas.items() if d != 0]
        if fnz:
            c, d = max(fnz)
            if c / p > 0.5:
                return f"stride ({d:+d} B)"
    if s.indirect / s.n > 0.5:
        return "indirect"
    return "unknown"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--out", default="lab4_partA")
    a = ap.parse_args()

    logs = find_logs(a.roots)
    if not logs:
        sys.exit("No pc_miss.log files found. Did you run Scarab with PC_MISS_LOG=1?")

    rows = {"D": [], "M": []}
    for wl in sorted(logs):
        files = logs[wl]
        print(f"{wl}: {len(files)} simpoint log(s)", file=sys.stderr)
        cnt, insts = pass1(files)
        top = {lvl: [pc for pc, _ in cnt[lvl].most_common(a.top)] for lvl in cnt}
        st = pass2(files, {lvl: set(v) for lvl, v in top.items()})
        for lvl in ("D", "M"):
            total = sum(cnt[lvl].values())
            for rank, pc in enumerate(top[lvl], 1):
                s = st[lvl][pc]
                n = cnt[lvl][pc]
                rows[lvl].append({
                    "Workload": wl,
                    "Ranking": rank,
                    "Load PC": "0x" + pc,
                    "Miss %": f"{100.0 * n / total:.2f}%" if total else "0%",
                    "Unique addresses": len(s.lines),
                    "MPKI": f"{1000.0 * n / insts:.3f}" if insts else "n/a",
                    "Memory access pattern": classify(s),
                })

    cols = ["Workload", "Ranking", "Load PC", "Miss %", "Unique addresses", "MPKI", "Memory access pattern"]
    md = []
    for lvl, title in (("D", "DCACHE misses"), ("M", "MLC misses")):
        name = "dcache" if lvl == "D" else "mlc"
        with open(f"{a.out}_{name}.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(rows[lvl])
        md.append(f"## Table: Top-{a.top} load PCs by {title}\n")
        md.append("| " + " | ".join(cols) + " |")
        md.append("|" + "---|" * len(cols))
        for r in rows[lvl]:
            md.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
        md.append("")
    with open(f"{a.out}_tables.md", "w") as fh:
        fh.write("\n".join(md))
    print("\n".join(md))
    print(f"\nWrote {a.out}_dcache.csv, {a.out}_mlc.csv, {a.out}_tables.md", file=sys.stderr)


if __name__ == "__main__":
    main()
