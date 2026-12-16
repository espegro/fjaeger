#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "pico/time.h"
uint32_t to_ms_since_boot(absolute_time_t time);
#include "../src/usb/cdc_console.c"

static char output[512];
static size_t pos;
static bool unlocked;
static unsigned deletes;
bool tud_cdc_connected(void) { return true; }
bool tud_cdc_write_available(void) { return true; }
void tud_cdc_write_char(char c) { assert(pos < sizeof(output) - 1); output[pos++] = c; }
void tud_cdc_write_flush(void) {}
void tud_task(void) {}
void tight_loop_contents(void) {}
fj_state_t fj_state_get(void) { return unlocked ? FJ_STATE_UNLOCKED : FJ_STATE_LOCKED; }
void fj_keys_ctap2_load(fj_ctap2_cred_t *creds) { (void)creds; assert(unlocked); }
const fj_profile_t *fj_keys_profile_get(unsigned i) { (void)i; assert(unlocked); return NULL; }
unsigned fj_keys_active_profile(void) { assert(unlocked); return 0; }
bool fj_ctap2_delete_cred(unsigned profile_id, const uint8_t *id) {
    assert(unlocked && profile_id == 0 && id[0] == 0xab);
    deletes++;
    return true;
}
void fj_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    (void)data; (void)len; memset(out, 0, 32);
}
static void check_echo(const char *input, const char *expected) {
    assert(strlen(input) == strlen(expected));
    for (size_t i = 0; input[i]; i++)
        assert(inline_echo(input, i, input[i]) == expected[i]);
}
int main(void) {
    check_echo("creds list", "creds list");
    check_echo("PROFILE SELECT 2", "PROFILE SELECT 2");
    check_echo("disk status", "disk status");
    check_echo("DISK FORMAT YES", "DISK FORMAT YES");
    check_echo("  UnLock  abc", "  UnLock  ***");
    check_echo("disk  SETPIN 1234", "disk  SETPIN ****");
    check_echo("DISK UNBLOCK code", "DISK UNBLOCK ****");
    check_echo("disk\tunlock 1234", "disk\tunlock ****");
    check_echo("restore abc def ghi", "restore *** *** ***");
    check_echo("BACKUP secret", "BACKUP ******");
    char args[] = "abababababababababababababababab yes";
    cmd_profile_list();
    cmd_creds("list", NULL);
    cmd_creds("del", args);
    assert(!deletes && !strcmp(output,
        "ERR device locked\r\nERR device locked\r\nERR device locked\r\n"));
    unlocked = true;
    cmd_creds("del", args);
    assert(deletes == 1);
    puts("console profile and credential authorization: ok");
}
