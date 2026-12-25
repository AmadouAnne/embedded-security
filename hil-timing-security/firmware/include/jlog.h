/*
 * Frozen per-task job journal in RAM (measurement channel independent of the
 * UART trace). Every job updates it on completion. At the first tick at or
 * after g_end_tick the tick hook copies it into g_jlog.frozen; later
 * completions (backlog drained once the attacker has stopped) only change
 * g_jlog.live. Both are read over the debug probe after the run
 * (hil/jlog_readout.py). Response times are 64-bit: the 32-bit cycle counter
 * wraps every 42.95 s at 100 MHz, less than the backlog of an overloaded run.
 */
#ifndef JLOG_H
#define JLOG_H

#include <stdint.h>
#include "app_config.h"

#define JLOG_MAGIC   0x4A4C4F47u   /* "JLOG" */
#define JLOG_VERSION 1u
#define JLOG_NONE    0xFFFFFFFFu

typedef struct {
    uint32_t completed;        /* jobs completed; job completed-1 was the last */
    uint32_t misses;           /* completed jobs with R > T */
    uint32_t first_miss_seq;   /* JLOG_NONE if no miss */
    uint32_t rmax_seq;
    uint64_t rmax_cyc;
} jlog_task_t;

typedef struct {
    uint32_t magic, version;
    uint32_t epoch_tick, end_tick;
    volatile uint32_t freeze_tick;   /* 0 until frozen */
    uint32_t cost_min, cost_max;     /* cycles spent in jlog_job, per call */
    uint32_t n_tasks;
    jlog_task_t live[TID_COUNT];
    jlog_task_t frozen[TID_COUNT];
} jlog_t;

extern jlog_t g_jlog;

void jlog_init(void);
void jlog_start(uint32_t epoch_tick, uint32_t end_tick);

/* Called by task tid at the end of its job k; returns the 64-bit response. */
uint64_t jlog_job(uint8_t tid, uint32_t k, uint32_t release_tick, uint32_t response32, uint32_t period_cyc);

void jlog_tick(uint32_t tick);       /* from the tick hook (ISR context) */

#endif
