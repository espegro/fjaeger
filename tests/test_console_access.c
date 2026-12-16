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
static uint32_t now, epoch;
static bool pressed, configured;
static unsigned resets, pins, provisions;
absolute_time_t get_absolute_time(void) { return now; }
uint32_t to_ms_since_boot(absolute_time_t t) { return (uint32_t)t; }
bool fj_boot_button_pressed(void) { return pressed; }
bool fj_u2f_presence_pending(void) { return false; }
void fj_led_set_presence_waiting(bool waiting) { (void)waiting; }
bool fj_state_pin_configured(void) { return configured; }
bool fj_state_ctap2_pin_configured(void) { return false; }
bool fj_keys_puk_configured(void) { return false; }
bool fj_msc_has_pin(void) { return false; }
bool fj_hmac_runtime_enabled(void) { return false; }
uint32_t fj_state_session_epoch(void) { return epoch; }
void fj_state_lock(void) { unlocked=false; epoch++; }
void fj_state_factory_reset(void) { resets++; configured=false; fj_state_lock(); }
void fj_state_job_start(fj_state_job_t *j, fj_job_kind_t kind, const char *pass,
                        const char *b, const char *c) {
    assert(!b && !c && !strcmp(pass,"new-pass"));
    assert(kind==FJ_JOB_SETPASS || kind==FJ_JOB_UNLOCK);
    j->kind=kind;
    j->result=FJ_RES_OK;
    if (kind==FJ_JOB_UNLOCK) unlocked=true;
}
bool fj_state_set_ctap2_pin(const char *pin) {
    assert(unlocked && !strcmp(pin,"4567"));
    pins++;
    return true;
}
bool fj_hmac_runtime_provision_development(bool approved,bool down,uint32_t t) {
    assert(approved && !down && now==t && unlocked);
    provisions++;
    return true;
}
static void approve_setup(void) {
    now+=31; poll_factory();
    pressed=true; now++; poll_factory(); now+=31; poll_factory();
    assert(!job_active);
    pressed=false; now++; poll_factory(); now+=31; poll_factory();
    assert(job_active && !factory_confirmation.presence.active && setup.active);
    assert(state_job.kind==FJ_JOB_SETPASS && continue_setup());
}
static void test_transfer(void) {
    check_echo("TRANSFER RESET YES HMAC new-pass 4567","TRANSFER ***** *** **** ******** ****");
    char invalid[][64]={"RESET NO HMAC new-pass 4567","RESET YES AUTO new-pass 4567",
        "RESET YES KEYS short 4567","BLANK YES KEYS new-pass 123",
        "RESET YES HMAC new-pass 4567 extra","RESET YES HMAC new-pass"};
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);i++)
        assert(!parse_setup(invalid[i],&setup));
    char locked[]="RESET YES HMAC new-pass 4567";
    cmd_transfer(locked);
    assert(!setup.active && !factory_confirmation.presence.active);
    unlocked=configured=true;
    char cancel[]="RESET YES HMAC new-pass 4567";
    cmd_transfer(cancel);
    assert(setup.active && !resets);
    epoch++; poll_factory();
    assert(!setup.active && !setup.pass[0] && !setup.pin[0] && !resets);
    pos=0;
    char erase[]="RESET YES HMAC new-pass 4567";
    cmd_transfer(erase);
    approve_setup();
    assert(resets==1 && !continue_setup());
    assert(!setup.active && !setup.pin[0] && !setup.pass[0] && pins==1 && provisions==1);
    job_active=false;
    fj_state_lock();
    pos=0;
    char blank[]="BLANK YES HMAC new-pass 4567";
    cmd_transfer(blank);
    approve_setup();
    fj_state_lock();
    assert(!continue_setup() && !setup.active && resets==1 && pins==1 && provisions==1);
    job_active=false;
    pos=0;
    memset(output,0,sizeof(output));
}

int main(void) {
    test_transfer();
    assert(!console_action_pending());
    factory_confirmation.presence.active = true;
    assert(console_action_pending());
    factory_confirmation.presence.active = false;
    hmac_change_pending = true;
    assert(console_action_pending());
    hmac_change_pending = false;
    presence_auto_pending = true;
    assert(console_action_pending());
    presence_auto_pending = false;
    assert(!console_action_pending());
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
