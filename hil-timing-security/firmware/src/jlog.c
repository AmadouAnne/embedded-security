#include "jlog.h"
#include "timing.h"
#include "FreeRTOS.h"
#include "task.h"
#include <string.h>

jlog_t g_jlog __attribute__((used, aligned(8)));

void jlog_init(void)
{
    memset(&g_jlog, 0, sizeof g_jlog);
    for (int i = 0; i < TID_COUNT; i++)
        g_jlog.live[i].first_miss_seq = JLOG_NONE;
    g_jlog.cost_min = UINT32_MAX;
    g_jlog.n_tasks = TID_COUNT;
    g_jlog.version = JLOG_VERSION;
    g_jlog.magic = JLOG_MAGIC;
}

void jlog_start(uint32_t epoch_tick, uint32_t end_tick)
{
    taskENTER_CRITICAL();
    g_jlog.epoch_tick = epoch_tick;
    g_jlog.end_tick = end_tick;
    taskEXIT_CRITICAL();
}

uint64_t jlog_job(uint8_t tid, uint32_t k, uint32_t release_tick, uint32_t response32, uint32_t period_cyc)
{
    uint32_t t0 = cyc_now();

    /* Unwrap: response32 is exact modulo 2^32 cycles; the tick count gives the
       elapsed time to within a few ticks, far less than half a wrap. */
    uint64_t coarse = (uint64_t)(xTaskGetTickCount() - release_tick) * CYC_PER_TICK;
    int32_t diff = (int32_t)(response32 - (uint32_t)coarse);
    uint64_t r = coarse + (int64_t)diff;

    taskENTER_CRITICAL();
    jlog_task_t *j = &g_jlog.live[tid];
    j->completed = k + 1u;
    if (r > period_cyc) {
        if (j->misses++ == 0)
            j->first_miss_seq = k;
    }
    if (r > j->rmax_cyc) {
        j->rmax_cyc = r;
        j->rmax_seq = k;
    }
    uint32_t cost = cyc_now() - t0;
    if (cost < g_jlog.cost_min) g_jlog.cost_min = cost;
    if (cost > g_jlog.cost_max) g_jlog.cost_max = cost;
    taskEXIT_CRITICAL();
    return r;
}

void jlog_tick(uint32_t tick)
{
    if (g_jlog.freeze_tick == 0 && g_jlog.end_tick != 0 && (int32_t)(tick - g_jlog.end_tick) >= 0) {
        memcpy(g_jlog.frozen, g_jlog.live, sizeof g_jlog.frozen);
        g_jlog.freeze_tick = tick;
    }
}
