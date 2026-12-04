/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <inttypes.h>
#include <zephyr/arch/riscv/sbi.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#define SBI_IMPL_XEN 7UL

static K_SEM_DEFINE(wakeup, 0, 1);
static bool expired_in_isr;

static void timer_expired(struct k_timer *timer)
{
	ARG_UNUSED(timer);
	expired_in_isr = k_is_in_isr();
	k_sem_give(&wakeup);
}

static K_TIMER_DEFINE(timer, timer_expired, NULL);

int main(void)
{
	struct sbiret id = sbi_get_impl_id();
	struct sbiret version = sbi_get_spec_version();
	struct sbiret base = sbi_probe_extension(SBI_EXT_BASE);
	struct sbiret time_ext = sbi_probe_extension(SBI_EXT_TIME);
	uint64_t start;
	uint64_t elapsed_ms;

	printk("Hello World! Zephyr RV64 DomU\n");
	if (id.error != SBI_SUCCESS || version.error != SBI_SUCCESS || id.uvalue != SBI_IMPL_XEN) {
		printk("FAIL: SBI discovery (errors %ld/%ld, ID %lu)\n", id.error, version.error,
		       id.uvalue);
		return 1;
	}
	printk("SBI provider: Xen (ID %lu), spec %lu.%lu\n", id.uvalue,
	       (version.uvalue >> 24) & 0x7fUL, version.uvalue & 0xffffffUL);
	if (base.error != SBI_SUCCESS || base.uvalue == 0UL || time_ext.error != SBI_SUCCESS ||
	    time_ext.uvalue == 0UL) {
		printk("FAIL: SBI extension probe\n");
		return 1;
	}
	printk("SBI extensions: BASE=yes, TIME=yes\n");

	start = k_cycle_get_64();
	k_timer_start(&timer, K_MSEC(100), K_NO_WAIT);
	if (k_sem_take(&wakeup, K_SECONDS(2)) != 0) {
		printk("FAIL: timer wait failed\n");
		return 1;
	}
	elapsed_ms = k_cyc_to_ms_floor64(k_cycle_get_64() - start);
	if (!expired_in_isr || elapsed_ms < 100U) {
		printk("FAIL: timer context or early expiry (%" PRIu64 " ms)\n", elapsed_ms);
		return 1;
	}
	printk("PASS: timer IRQ woke Zephyr after %" PRIu64 " ms\n", elapsed_ms);
	return 0;
}
