/* Real PIN wrapping and XTS over simulated flash. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define DISK_FLASH_START 0x100000u
#include "../src/usb/msc_disk.c"

_Alignas(4) uint8_t test_flash[PICO_FLASH_SIZE_BYTES];
void flash_range_erase(uint32_t off, size_t len) {
    assert(off + len <= sizeof(test_flash));
    memset(test_flash + off, 0xff, len);
}
void flash_range_program(uint32_t off, const uint8_t *data, size_t len) {
    assert(off + len <= sizeof(test_flash));
    memcpy(test_flash + off, data, len);
}
fj_state_t fj_state_get(void) { return FJ_STATE_UNLOCKED; }
bool fj_state_brute_ok(fj_brute_ctx_t ctx) { return ctx == FJ_BRUTE_DISK; }
void fj_state_brute_success(fj_brute_ctx_t ctx) { assert(ctx == FJ_BRUTE_DISK); }
void fj_state_brute_failure(fj_brute_ctx_t ctx) { assert(ctx == FJ_BRUTE_DISK); }
bool fj_state_job_step(fj_state_job_t *j) { (void)j; assert(0); return false; }
void fj_state_job_start(fj_state_job_t *j, fj_job_kind_t kind, const char *a,
                        const char *b, const char *c) {
    (void)j; (void)kind; (void)a; (void)b; (void)c; assert(0);
}
static void assert_locked(void) {
    assert(!fj_msc_is_ready());
    for (size_t i = 0; i < sizeof(disk_key); i++) assert(!disk_key[i]);
}
int main(void) {
    static fj_disk_job_t job;
    memset(test_flash, 0xff, sizeof(test_flash));
    fj_keys_init();
    fj_msc_init();
    assert(fj_msc_set_pin("4321"));
    assert(fj_msc_is_ready());
    fj_msc_force_lock();
    test_flash[DISK_FLASH_START] ^= 1;
    assert(!fj_msc_unlock("4321"));
    assert_locked();
    fj_disk_job_start(&job, FJ_JOB_DISK_FORMAT, "1234");
    while (fj_disk_job_step(&job)) {}
    assert(job.result == FJ_RES_BAD_PIN);
    assert_locked();
    fj_disk_job_start(&job, FJ_JOB_DISK_FORMAT, "4321");
    while (fj_disk_job_step(&job)) assert(!fj_msc_is_ready());
    assert(job.result == FJ_RES_OK && fj_msc_is_ready());
    fj_msc_force_lock();
    assert(fj_msc_unlock("4321"));
    fj_disk_job_start(&job, FJ_JOB_DISK_FORMAT, NULL);
    assert(fj_disk_job_step(&job) && !fj_msc_is_ready());
    fj_disk_job_cancel(&job);
    assert_locked();
    assert(!job.busy && !job.format_remaining);
    puts("MSC recovery, reauthentication and format cancellation: ok");
}
