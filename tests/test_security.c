#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

#include "crypto.h"
#include "job.h"
#include "keys.h"
#include "state.h"
#include "combined_device_restore.h"
#include "pico/time.h"

static uint8_t stored_pin[32];
static uint8_t stored_pin_salt[16];
static uint8_t stored_ctap2_verifier[16];
static uint8_t stored_puk[32];
static uint8_t stored_puk_salt[16];
static bool have_pin;
static bool have_puk;
static bool have_ctap2;
static fj_security_t security;
static int64_t now_us;
static unsigned disk_lock_count;
static unsigned ctap_forget_count;
static unsigned wipe_count;
static bool wipe_should_fail;
static jmp_buf wipe_halt_jump;
static unsigned hmac_forget_count;
static unsigned token_reset_count;
static uint32_t stored_timeout;
static bool have_timeout;
static uint8_t stored_m_enc_pin[32];
static uint8_t stored_m_salt_pin[16];
static uint8_t stored_m_enc_puk[32];
static uint8_t stored_m_salt_puk[16];
static bool have_master;
static uint8_t backup_store[FJ_BLOB_MAX];
static size_t backup_len;
static uint32_t backup_writes;
static uint32_t backup_deletes;

absolute_time_t get_absolute_time(void) { return now_us; }

int64_t absolute_time_diff_us(absolute_time_t from, absolute_time_t to) {
    return to - from;
}

/* A deterministic host-test hash. These tests exercise state transitions,
 * not the production SHA-256 implementation. */
void fj_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    memset(out, 0, 32);
    for (size_t i = 0; i < len; i++) {
        out[i % 32] ^= (uint8_t)(data[i] + (uint8_t)i);
    }
}

/* Deterministic RNG so salt generation is reproducible in the test. */
void fj_random(void *buf, size_t len) {
    static uint8_t c = 0x5a;
    uint8_t *p = buf;
    for (size_t i = 0; i < len; i++) p[i] = c++;
}

/* Deterministic PBKDF2 stand-in: consistent for the same (pw, salt), which is
 * all the state machine needs. (The real KDF is tested on the device.) */
bool fj_pbkdf2_sha256(const uint8_t *pw, size_t pw_len, const uint8_t *salt,
                      size_t salt_len, uint32_t iter, uint8_t out[32]) {
    memset(out, 0, 32);
    size_t n = 0;
    for (size_t i = 0; i < pw_len; i++) { out[n % 32] ^= (uint8_t)(pw[i] + i); n++; }
    for (size_t i = 0; i < salt_len; i++) out[(n + i) % 32] ^= (uint8_t)(salt[i] + i);
    out[0] ^= (uint8_t)iter;
    return true;
}

/* Resumable-KDF stand-in for the cooperative jobs: deterministic for the same
 * (password, salt), which is all the state machine needs. The result is
 * produced eagerly in fj_kdf_begin() so a job finishes on its first step. */
void fj_kdf_fill(fj_kdf_t *k, const uint8_t *pw, size_t pw_len,
                 const uint8_t *salt, size_t salt_len, uint32_t iter) {
    memset(k->out, 0, 32);
    size_t n = 0;
    for (size_t i = 0; i < pw_len; i++) { k->out[n % 32] ^= (uint8_t)(pw[i] + i); n++; }
    for (size_t i = 0; i < salt_len; i++) k->out[(n + i) % 32] ^= (uint8_t)(salt[i] + i);
    k->out[0] ^= (uint8_t)iter;
    k->running = false;
}

bool fj_kdf_begin(fj_kdf_t *k, const uint8_t *pw, size_t pw_len,
                  const uint8_t *salt, size_t salt_len, uint32_t iter) {
    if (!k) return false;
    memset(k, 0, sizeof(*k));
    if (pw_len > FJ_KDF_PW_MAX) return false;
    memcpy(k->password, pw, pw_len); k->pw_len = pw_len;
    memcpy(k->salt, salt, salt_len); k->salt_len = salt_len;
    k->iterations = iter;
    fj_kdf_fill(k, pw, pw_len, salt, salt_len, iter);
    return true;
}

bool fj_kdf_step(fj_kdf_t *k) {
    if (!k) return false;
    bool r = k->running;
    k->running = false;
    return r;
}

bool fj_kdf_result(const fj_kdf_t *k, uint8_t out[32]) {
    if (!k || !out) return false;
    memcpy(out, k->out, 32);
    return true;
}

bool fj_msc_is_ready(void) { return true; }


bool fj_keys_set_passphrase(const uint8_t pbkdf2_hash[32], const uint8_t salt[16]) {
    memcpy(stored_pin, pbkdf2_hash, 32);
    memcpy(stored_pin_salt, salt, 16);
    have_pin = true;
    security.pass_fail = 0;
    security.pass_blocked = 0;
    return true;
}

bool fj_keys_passphrase_configured(void) { return have_pin; }

void fj_keys_get_passphrase(uint8_t pbkdf2_hash[32], uint8_t salt[16]) {
    memcpy(pbkdf2_hash, stored_pin, 32);
    memcpy(salt, stored_pin_salt, 16);
}

bool fj_keys_set_ctap2_pin(const uint8_t verifier[16]) {
    memcpy(stored_ctap2_verifier, verifier, 16);
    have_ctap2 = true;
    return true;
}

bool fj_keys_ctap2_pin_configured(void) { return have_ctap2; }

void fj_keys_get_ctap2_pin(uint8_t verifier[16]) {
    memcpy(verifier, stored_ctap2_verifier, 16);
}
void fj_led_pin_lock(void) {}
void fj_led_pin_unlock(void) {}

bool fj_keys_get_security(fj_security_t *out) {
    *out = security;
    return true;
}

bool fj_keys_set_security(const fj_security_t *in) {
    security = *in;
    return true;
}

bool fj_keys_set_puk(const uint8_t pbkdf2_hash[32], const uint8_t salt[16]) {
    memcpy(stored_puk, pbkdf2_hash, 32);
    memcpy(stored_puk_salt, salt, 16);
    have_puk = true;
    security.puk_fail = 0;
    return true;
}

bool fj_keys_get_puk(uint8_t pbkdf2_hash[32], uint8_t salt[16]) {
    if (!have_puk) return false;
    memcpy(pbkdf2_hash, stored_puk, 32);
    memcpy(salt, stored_puk_salt, 16);
    return true;
}

bool fj_keys_puk_configured(void) { return have_puk; }

void fj_keys_wipe(void) {
    memset(stored_pin, 0, sizeof(stored_pin));
    memset(stored_pin_salt, 0, sizeof(stored_pin_salt));
    memset(stored_ctap2_verifier, 0, sizeof(stored_ctap2_verifier));
    memset(stored_puk, 0, sizeof(stored_puk));
    memset(stored_puk_salt, 0, sizeof(stored_puk_salt));
    memset(&security, 0, sizeof(security));
    memset(stored_m_enc_pin, 0, sizeof(stored_m_enc_pin));
    memset(stored_m_salt_pin, 0, sizeof(stored_m_salt_pin));
    memset(stored_m_enc_puk, 0, sizeof(stored_m_enc_puk));
    memset(stored_m_salt_puk, 0, sizeof(stored_m_salt_puk));
    have_pin = false;
    have_puk = false;
    have_ctap2 = false;
    have_timeout = false;
    have_master = false;
    wipe_count++;
}
void fj_keys_forget_ram(void) { fj_keys_wipe(); }
void fj_keys_init(void) {}
bool fj_keys_ready(void) { return true; }
void fj_hmac_store_forget_ram(void) { hmac_forget_count++; }
void fj_hmac_runtime_forget(void) {}
static bool legacy_backup_safe = true;
bool fj_hmac_store_legacy_backup_safe(void) { return legacy_backup_safe; }
static bool mock_hmac_enabled;
bool fj_hmac_runtime_enabled(void) { return mock_hmac_enabled; }
bool fj_hmac_runtime_init(const uint8_t *otp,bool pressed,uint32_t now) { (void)otp; (void)pressed; (void)now; return true; }
static unsigned combined_restore_commits;
static unsigned combined_restore_cancels;
bool fj_combined_device_restore_prepare(const uint8_t *b,size_t n,const uint8_t k[32],fj_backup_payload_t *p) {
    (void)b; (void)n; (void)k; memset(p,0,sizeof(*p)); return true;
}
bool fj_combined_device_restore_commit(const fj_backup_payload_t *p,const fj_restore_wraps_t *w,const uint8_t s[16],const uint8_t n[12],const uint8_t t[16]) {
    (void)p; (void)w; (void)s; (void)n; (void)t; combined_restore_commits++; return true;
}
void fj_combined_device_restore_cancel(void) { combined_restore_cancels++; }
bool fj_combined_device_backup(const fj_backup_payload_t *k,const uint8_t a[32],const uint8_t b[16],const uint8_t c[12],uint8_t *o,size_t n) {
    (void)k; (void)a; (void)b; (void)c;
    if (!mock_hmac_enabled || n<4) return false;
    memset(o,0,n); memcpy(o,"FJCP",4); o[4]=1; return true;
}
bool fj_hmac_store_init(void) { return true; }
void fj_hmac_config_forget_ram(void) {}
bool fj_factory_wipe_start(void) { return !wipe_should_fail; }
_Noreturn void fj_factory_wipe_halt(void) { longjmp(wipe_halt_jump,1); }

bool fj_keys_get_timeout(uint32_t *seconds) {
    if (!have_timeout) return false;
    *seconds = stored_timeout;
    return true;
}

bool fj_keys_set_timeout(uint32_t seconds) {
    stored_timeout = seconds;
    have_timeout = true;
    return true;
}

void fj_store_begin(void) {}
bool fj_store_commit(void) { return true; }
void fj_store_abort(void) {}

/* Master key stubs. */
bool fj_keys_master_key_set(void) { return have_master; }

bool fj_keys_set_master_pin_wrap(const uint8_t enc[32], const uint8_t salt[16]) {
    memcpy(stored_m_enc_pin, enc, 32);
    memcpy(stored_m_salt_pin, salt, 16);
    have_master = true;
    return true;
}

bool fj_keys_get_master_pin_wrap(uint8_t enc[32], uint8_t salt[16]) {
    if (!have_master) return false;
    memcpy(enc, stored_m_enc_pin, 32);
    memcpy(salt, stored_m_salt_pin, 16);
    return true;
}

bool fj_keys_set_master_puk_wrap(const uint8_t enc[32], const uint8_t salt[16]) {
    memcpy(stored_m_enc_puk, enc, 32);
    memcpy(stored_m_salt_puk, salt, 16);
    have_master = true;
    return true;
}

bool fj_keys_get_master_puk_wrap(uint8_t enc[32], uint8_t salt[16]) {
    if (!have_master) return false;
    memcpy(enc, stored_m_enc_puk, 32);
    memcpy(salt, stored_m_salt_puk, 16);
    return true;
}

void fj_msc_lock(void) { disk_lock_count++; }
void fj_msc_force_lock(void) {}
void fj_ctap2_forget_all(void) { ctap_forget_count++; }
void fj_ctap2_init(void) {}
void fj_ctap2_forget_profile(unsigned profile_id) { (void)profile_id; ctap_forget_count++; }
void fj_ctap2_invalidate_discovery(void) {}
void fj_pin_reset_token(void) { token_reset_count++; }

bool fj_keys_profile_erase(unsigned profile_id) {
    (void)profile_id;
    return true;
}

/* --- backup / restore stubs --- */
/* Simulate AES-GCM tag authentication keyed by the wrap key, so a wrong
 * backup password yields a tag mismatch (like the real mbedTLS GCM). */
bool fj_aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *in, size_t len,
                        uint8_t *out, uint8_t tag[16]) {
    memcpy(out, in, len);
    for (int i = 0; i < 16; i++) tag[i] = key[i] ^ nonce[i % 12];
    return true;
}
bool fj_aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t tag[16],
                        const uint8_t *in, size_t len, uint8_t *out) {
    for (int i = 0; i < 16; i++) {
        if (tag[i] != (key[i] ^ nonce[i % 12])) return false;
    }
    memcpy(out, in, len);
    return true;
}
bool fj_msc_backup_write(const uint8_t *data, size_t len) {
    if (!data || len == 0 || len > sizeof(backup_store)) return false;
    memcpy(backup_store, data, len);
    backup_len = len;
    backup_writes++;
    return true;
}
bool fj_msc_backup_read(uint8_t *out, size_t cap, size_t *len) {
    if (backup_len == 0 || cap < backup_len) return false;
    memcpy(out, backup_store, backup_len);
    *len = backup_len;
    return true;
}
bool fj_msc_backup_delete(void) { backup_len = 0; backup_deletes++; return true; }
bool fj_msc_backup_exists(void) { return backup_len > 0; }

static fj_backup_payload_t backup_payload;
bool fj_keys_backup_fill(fj_backup_payload_t *out) {
    *out = backup_payload;
    return true;
}
bool fj_keys_backup_restore(const fj_backup_payload_t *in) {
    backup_payload = *in;
    return true;
}

static void reset_fixture(void) {
    memset(stored_pin, 0, sizeof(stored_pin));
    memset(stored_pin_salt, 0, sizeof(stored_pin_salt));
    memset(stored_ctap2_verifier, 0, sizeof(stored_ctap2_verifier));
    memset(stored_puk, 0, sizeof(stored_puk));
    memset(stored_puk_salt, 0, sizeof(stored_puk_salt));
    memset(&security, 0, sizeof(security));
    memset(stored_m_enc_pin, 0, sizeof(stored_m_enc_pin));
    memset(stored_m_salt_pin, 0, sizeof(stored_m_salt_pin));
    memset(stored_m_enc_puk, 0, sizeof(stored_m_enc_puk));
    memset(stored_m_salt_puk, 0, sizeof(stored_m_salt_puk));
    have_pin = false;
    have_puk = false;
    have_ctap2 = false;
    have_timeout = false;
    have_master = false;
    now_us = 0;
    disk_lock_count = 0;
    ctap_forget_count = 0;
    wipe_count = 0;
    wipe_should_fail = false;
    hmac_forget_count = 0;
    backup_len = 0;
    backup_writes = 0;
    backup_deletes = 0;
    memset(&backup_payload, 0, sizeof(backup_payload));
    backup_payload.active_profile_valid = 1;
    backup_payload.profiles[0].in_use = true;
    fj_state_brute_success(FJ_BRUTE_PASS);
    fj_state_brute_success(FJ_BRUTE_PUK);
    fj_state_brute_success(FJ_BRUTE_DISK);
    fj_state_init();
}

static void test_pin_block_and_puk_recovery(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));
    fj_state_lock();

    for (unsigned i = 0; i < FJ_MAX_PIN_FAILS; i++) {
        /* The brute-force backoff grows a delay between failed attempts;
         * advance the clock past the cap so each try is actually verified. */
        now_us += 40000000;
        assert(!fj_state_unlock("wrong"));
    }
    assert(fj_state_pass_blocked());
    assert(!fj_state_unlock("testpass1"));
    assert(fj_state_unlock_puk("recovery-code") == FJ_PUK_OK);
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
    assert(!fj_state_pass_blocked());
    assert(security.pass_fail == 0);
}

static void test_auto_lock_closes_disk(void) {
    reset_fixture();
    assert(fj_state_timeout() == FJ_DEFAULT_TIMEOUT_SEC);
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_timeout(2));
    fj_state_init();
    assert(fj_state_timeout() == 2);
    assert(fj_state_unlock("testpass1"));
    unsigned before = disk_lock_count;
    now_us = 1999999;
    fj_state_tick();
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
    now_us = 2000000;
    fj_state_tick();
    assert(fj_state_get() == FJ_STATE_LOCKED);
    assert(disk_lock_count == before + 1);

    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_timeout(0));
    fj_state_init();
    assert(fj_state_timeout() == 0);
    assert(fj_state_unlock("testpass1"));
    now_us += 24LL * 60 * 60 * 1000000;
    fj_state_tick();
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
}

static void test_wrong_puk_factory_wipes_live_state(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));
    fj_state_lock();

    for (unsigned i = 1; i < FJ_MAX_PUK_FAILS; i++) {
        /* Pace the attempts past the brute-force backoff cap. */
        now_us += 40000000;
        assert(fj_state_verify_puk("wrong-puk") == FJ_PUK_WRONG);
    }
    now_us += 40000000;
    fj_state_brute_failure(FJ_BRUTE_CTAP);
    assert(!fj_state_brute_ok(FJ_BRUTE_CTAP));
    assert(fj_state_verify_puk("wrong-puk") == FJ_PUK_WIPED);
    assert(wipe_count == 1);
    assert(hmac_forget_count == 1);
    assert(ctap_forget_count == 1);
    assert(!fj_state_pin_configured());
    assert(fj_state_get() == FJ_STATE_LOCKED);
    assert(fj_state_timeout() == FJ_DEFAULT_TIMEOUT_SEC);
    assert(fj_state_brute_ok(FJ_BRUTE_CTAP));
    assert(!have_pin && !have_puk);
}

static void test_wipe_failure_halts_after_forgetting_live_keys(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    uint8_t master[32]; assert(fj_state_cwk(master));
    wipe_should_fail=true;
    if (setjmp(wipe_halt_jump)==0) {
        fj_state_factory_reset();
        assert(!"failed wipe must halt");
    }
    assert(fj_state_get()==FJ_STATE_LOCKED);
    assert(!fj_state_cwk(master));
    assert(!fj_state_pin_configured());
    assert(wipe_count==1 && hmac_forget_count==1);
    wipe_should_fail=false;
}

static void test_wrong_puk_wipe_failure_halts(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));
    fj_state_lock();
    for (unsigned i=1;i<FJ_MAX_PUK_FAILS;i++) {
        now_us+=40000000;
        assert(fj_state_verify_puk("wrong-puk")==FJ_PUK_WRONG);
    }
    wipe_should_fail=true;
    if (setjmp(wipe_halt_jump)==0) {
        now_us+=40000000;
        (void)fj_state_verify_puk("wrong-puk");
        assert(!"PUK-triggered wipe failure must halt");
    }
    assert(fj_state_get()==FJ_STATE_LOCKED);
    assert(!fj_state_pin_configured() && hmac_forget_count==1);
    wipe_should_fail=false;
}

static void test_profile_erase_consistent(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));

    unsigned before = ctap_forget_count;
    /* Erasing a non-active profile must purge the live CTAP2 cache and the
     * persistent profile store in one operation. */
    assert(fj_state_profile_erase(1));
    assert(ctap_forget_count == before + 1);
}

static void test_brute_force_delay_backoff(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    fj_state_lock();

    /* Immediately after boot an attempt is allowed. */
    now_us = 0;
    assert(fj_state_brute_ok(FJ_BRUTE_PASS));
    assert(!fj_state_unlock("wrong"));   /* failure 1: 2 s delay */

    /* A second attempt within the delay window is refused outright (before
     * any PBKDF2 work) and does not consume a retry. */
    now_us = 1000000;
    assert(!fj_state_brute_ok(FJ_BRUTE_PASS));
    assert(!fj_state_unlock("wrong"));

    /* After the delay has elapsed a wrong attempt is counted again. */
    now_us = 1999999;
    assert(!fj_state_brute_ok(FJ_BRUTE_PASS));
    now_us = 2000000;
    assert(fj_state_brute_ok(FJ_BRUTE_PASS));
    assert(!fj_state_unlock("wrong"));   /* failure 2: 4 s delay */

    now_us = 5000000;
    assert(!fj_state_brute_ok(FJ_BRUTE_PASS));
    now_us = 6000001;
    assert(fj_state_brute_ok(FJ_BRUTE_PASS));

    /* The PIN delay does not affect a PUK attempt (separate contexts). */
    assert(fj_state_brute_ok(FJ_BRUTE_PUK));

    /* A correct PIN clears the backoff. */
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
    assert(fj_state_brute_ok(FJ_BRUTE_PASS));
}

static void test_master_key_at_rest(void) {
    reset_fixture();

    /* No PIN, no master key. */
    uint8_t m[32];
    assert(!fj_state_cwk(m));
    assert(!fj_keys_master_key_set());

    /* Setting a PIN creates and wraps the master key M. */
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_keys_master_key_set());
    assert(!fj_state_cwk(m));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_cwk(m));

    /* The wrapped form stored in flash must differ from the plaintext M. */
    uint8_t enc[32], salt[16];
    assert(fj_keys_get_master_pin_wrap(enc, salt));
    assert(memcmp(enc, m, 32) != 0);

    /* Setting the PUK wraps M with the PUK too (a separate wrapped form). */
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));
    assert(fj_keys_get_master_puk_wrap(enc, salt));

    /* Locking wipes M from RAM; the wrapped forms remain in flash. */
    fj_state_lock();
    assert(!fj_state_cwk(m));
    assert(fj_keys_master_key_set());

    /* Re-entering the PIN recovers the same M. */
    assert(fj_state_unlock("testpass1"));
    uint8_t m2[32];
    assert(fj_state_cwk(m2));
    assert(memcmp(m, m2, 32) == 0);

    /* A factory wipe clears the persisted M too. */
    fj_state_factory_reset();
    assert(!fj_keys_master_key_set());
    assert(!fj_state_cwk(m));
}

static void test_puk_sets_new_pin_preserves_keys(void) {
    reset_fixture();

    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));
    uint8_t m_orig[32];
    assert(fj_state_cwk(m_orig));
    fj_state_lock();

    /* Block the PIN, then recover with the PUK. The PUK must recover M, so
     * the keys stay usable and a new PIN can be set. */
    now_us = 0;
    assert(!fj_state_unlock("wrong"));
    now_us += 40000000;
    for (unsigned i = 1; i < FJ_MAX_PIN_FAILS; i++) {
        now_us += 40000000;
        assert(!fj_state_unlock("wrong"));
    }
    assert(fj_state_pass_blocked());
    assert(!fj_state_unlock("testpass1"));

    /* PUK recovery unlocks and recovers the same master key M. */
    assert(fj_state_unlock_puk("recovery-code") == FJ_PUK_OK);
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
    uint8_t m_puk[32];
    assert(fj_state_cwk(m_puk));
    assert(memcmp(m_orig, m_puk, 32) == 0);

    /* Now set a NEW PIN; M (and thus the keys) is preserved, just re-wrapped
     * with the new PIN. */
    assert(fj_state_set_passphrase("newpass456"));
    assert(fj_state_unlock("newpass456"));
    uint8_t m_new[32];
    assert(fj_state_cwk(m_new));
    assert(memcmp(m_orig, m_new, 32) == 0);

    /* The old PIN no longer works; the new PIN does. */
    fj_state_lock();
    assert(!fj_state_unlock("testpass1"));
    /* A wrong-PIN attempt imposed a backoff delay; wait it out. */
    now_us += 40000000;
    assert(fj_state_unlock("newpass456"));
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
}

static void test_backup_restore(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));

    uint8_t m[32];
    assert(fj_state_cwk(m));

    /* Write a backup with a dedicated password. */
    assert(fj_state_backup_write("backup-pass"));
    assert(backup_len > 0);
    assert(backup_writes == 1);
    char too_long[66];
    memset(too_long, 'x', 65);
    too_long[65] = 0;
    assert(!fj_state_backup_restore("backup-pass", too_long, "valid-puk"));
    assert(!fj_state_backup_restore("backup-pass", "valid-pass", too_long));
    static fj_state_job_t pending_backup;
    fj_state_job_start(&pending_backup, FJ_JOB_BACKUP, "backup-pass", NULL, NULL);
    assert(pending_backup.busy);
    legacy_backup_safe = false;
    assert(!fj_state_job_step(&pending_backup));
    assert(pending_backup.result != FJ_RES_OK);
    assert(!fj_state_backup_write("backup-pass"));
    assert(!fj_state_backup_restore("backup-pass", "restored-pin", "restored-puk"));
    assert(backup_writes == 1);
    legacy_backup_safe = true;

    mock_hmac_enabled=true; legacy_backup_safe=false;
    assert(fj_state_backup_write("backup-pass"));
    assert(backup_writes==2 && memcmp(backup_store,"FJCP",4)==0);
    static fj_state_job_t pending_restore;
    fj_state_job_start(&pending_restore,FJ_JOB_RESTORE,"backup-pass","restored-pin","restored-puk");
    while (pending_restore.busy && pending_restore.phase==0) fj_state_job_step(&pending_restore);
    assert(pending_restore.busy && pending_restore.phase==1);
    unsigned cancelled_before=combined_restore_cancels;
    fj_state_job_cancel(&pending_restore);
    assert(!pending_restore.busy && combined_restore_cancels==cancelled_before+1);
    assert(combined_restore_commits==0);
    assert(fj_state_backup_restore("backup-pass", "restored-pin", "restored-puk"));
    assert(combined_restore_commits==1 && fj_state_get()==FJ_STATE_LOCKED);
    mock_hmac_enabled=false; legacy_backup_safe=true;
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_backup_write("backup-pass"));

    /* Locking wipes M from RAM. */
    fj_state_lock();
    assert(!fj_state_cwk(m));

    /* Restore with the correct password + new PIN/PUK recovers the same
     * master key M and sets the new secrets. */
    assert(fj_state_backup_restore("backup-pass", "restored-pin", "restored-puk"));
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
    assert(fj_state_pin_configured());
    assert(fj_keys_puk_configured());
    uint8_t m2[32];
    assert(fj_state_cwk(m2));
    assert(memcmp(m, m2, 32) == 0);

    /* A wrong password must fail and not clobber M. */
    uint8_t m_before[32];
    assert(fj_state_cwk(m_before));
    assert(!fj_state_backup_restore("wrong-pass", "valid-new-pass", "valid-new-puk"));
    assert(fj_state_cwk(m2));
    assert(memcmp(m_before, m2, 32) == 0);
    fj_state_lock();
    assert(fj_state_unlock("restored-pin"));
    assert(fj_state_cwk(m2));
    assert(memcmp(m_before, m2, 32) == 0);
    fj_state_lock();
    assert(fj_state_unlock_puk("restored-puk") == FJ_PUK_OK);
    assert(fj_state_cwk(m2));
    assert(memcmp(m_before, m2, 32) == 0);
}

static void test_restore_v2_backup(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    uint8_t original[32], recovered[32], tag[16];
    assert(fj_state_cwk(original));
    backup_payload.profiles[1].in_use = true;
    memcpy(backup_payload.profiles[1].name, "old", 4);
    backup_payload.active_profile = 1;
    backup_payload.active_profile_valid = 1;
    backup_payload.ctap2[11].in_use = true;
    backup_payload.ctap2[11].credential_id[0] = 0x55;
    assert(fj_state_backup_write("backup-pass"));
    memcpy(tag, backup_store + backup_len - sizeof(tag), sizeof(tag));
    fj_backup_payload_v2_t legacy = {0};
    memcpy(legacy.master, original, sizeof(original));
    memcpy(legacy.profiles, backup_payload.profiles, sizeof(legacy.profiles));
    memcpy(legacy.ctap2, backup_payload.ctap2, sizeof(legacy.ctap2));
    legacy.active_profile = 1; legacy.active_profile_valid = 1;
    const size_t header = 4 + 1 + 16 + 12;
    backup_store[4] = 2;
    memcpy(backup_store + header, &legacy, sizeof(legacy));
    memcpy(backup_store + header + sizeof(legacy), tag, sizeof(tag));
    backup_len = header + sizeof(legacy) + sizeof(tag);
    fj_state_lock();
    legacy.ctap2[11].user_id_len = FJ_USER_ID_LEN + 1;
    memcpy(backup_store + header, &legacy, sizeof(legacy));
    assert(!fj_state_backup_restore("backup-pass", "new-passphrase", "new-recovery"));
    legacy.ctap2[11].user_id_len = 0;
    memcpy(backup_store + header, &legacy, sizeof(legacy));
    assert(fj_state_backup_restore("backup-pass", "new-passphrase", "new-recovery"));
    assert(fj_state_cwk(recovered) && memcmp(original, recovered, sizeof(original)) == 0);
    assert(backup_payload.active_profile == 1 && backup_payload.ctap2[11].credential_id[0] == 0x55);
    assert(!backup_payload.ctap2[12].in_use && !backup_payload.profiles[8].in_use);
}


/* FJ-N002: the unlock passphrase and the CTAP2 PIN are independent retry
 * domains. A blocked CTAP2 PIN must not block the passphrase, and vice versa;
 * PUK recovery clears both. */
static void test_retry_domain_split(void) {
    reset_fixture();
    fj_security_t sec;

    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_set_puk("recovery-code"));

    /* A blocked CTAP2 PIN must not block the unlock passphrase. */
    memset(&sec, 0, sizeof(sec));
    sec.ctap_pin_fail = FJ_MAX_PIN_FAILS;
    sec.ctap_pin_blocked = 1;
    assert(fj_keys_set_security(&sec));
    assert(!fj_state_pass_blocked());

    /* A blocked passphrase must leave the CTAP2 counters untouched. */
    memset(&sec, 0, sizeof(sec));
    sec.pass_fail = FJ_MAX_PASS_FAILS;
    sec.pass_blocked = 1;
    assert(fj_keys_set_security(&sec));
    assert(fj_state_pass_blocked());
    fj_keys_get_security(&sec);
    assert(sec.pass_blocked == 1);
    assert(sec.ctap_pin_blocked == 0 && sec.ctap_pin_fail == 0);

    /* PUK recovery clears both domains. */
    fj_state_lock();
    assert(fj_state_unlock_puk("recovery-code") == FJ_PUK_OK);
    assert(fj_state_get() == FJ_STATE_UNLOCKED);
    assert(!fj_state_pass_blocked());
    fj_keys_get_security(&sec);
    assert(sec.ctap_pin_blocked == 0);
    assert(sec.ctap_pin_fail == 0);
    assert(sec.pass_blocked == 0 && sec.pass_fail == 0);

    puts("retry-domain split (passphrase vs CTAP2 PIN): ok");
}

static void test_completed_job_is_scrubbed(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    fj_state_lock();

    fj_state_job_t job;
    memset(&job, 0xa5, sizeof(job));
    fj_state_job_start(&job, FJ_JOB_UNLOCK, "testpass1", NULL, NULL);
    while (fj_state_job_step(&job)) {}

    assert(job.kind == FJ_JOB_UNLOCK);
    assert(job.result == FJ_RES_OK);
    assert(!job.busy);
    for (size_t i = 0; i < sizeof(job.a1); i++) assert(job.a1[i] == 0);
    for (size_t i = 0; i < sizeof(job.kdf); i++)
        assert(((const uint8_t *)job.kdf)[i] == 0);
    for (size_t i = 0; i < sizeof(job.payload); i++)
        assert(((const uint8_t *)&job.payload)[i] == 0);
}

static void test_lock_cancels_secret_jobs(void) {
    reset_fixture();
    assert(fj_state_set_passphrase("testpass1"));
    assert(fj_state_unlock("testpass1"));
    uint8_t original_master[32], after[32];
    assert(fj_state_cwk(original_master));

    fj_state_job_t job;
    fj_state_job_start(&job, FJ_JOB_SETPASS, "replacement-pass", NULL, NULL);
    fj_state_lock();
    assert(!fj_state_job_step(&job));
    assert(job.result != FJ_RES_OK);
    assert(fj_state_unlock("testpass1"));
    assert(fj_state_cwk(after));
    assert(memcmp(original_master, after, sizeof(after)) == 0);

    fj_state_job_start(&job, FJ_JOB_SETPUK, "replacement-puk", NULL, NULL);
    now_us += 2000000;
    assert(fj_state_set_timeout(1));
    now_us += 1000000;
    fj_state_tick();
    assert(fj_state_get() == FJ_STATE_LOCKED);
    assert(!fj_state_job_step(&job));
    assert(job.result != FJ_RES_OK);
    assert(!fj_keys_puk_configured());

    assert(fj_state_unlock("testpass1"));
    unsigned before = token_reset_count;
    fj_state_brute_failure(FJ_BRUTE_CTAP);
    assert(!fj_state_brute_ok(FJ_BRUTE_CTAP));
    assert(fj_state_set_ctap2_pin("1234"));
    assert(fj_state_brute_ok(FJ_BRUTE_CTAP));
    assert(token_reset_count == before + 1);
}

static void test_restore_cancelled_each_phase(void) {
    for (unsigned phase = 0; phase <= 4; phase++) {
        reset_fixture();
        assert(fj_state_set_passphrase("testpass1"));
        assert(fj_state_unlock("testpass1"));
        assert(fj_state_backup_write("backup-pass"));
        uint8_t before[32], after[32];
        assert(fj_state_cwk(before));
        fj_state_job_t job;
        fj_state_job_start(&job, FJ_JOB_RESTORE, "backup-pass", "new-passphrase", "new-recovery");
        while (job.phase < phase) assert(fj_state_job_step(&job));
        assert(fj_state_set_timeout(1));
        now_us += 1000000;
        fj_state_tick();
        assert(fj_state_get() == FJ_STATE_LOCKED);
        assert(!fj_state_job_step(&job));
        assert(job.result != FJ_RES_OK);
        for (size_t i = 0; i < sizeof(job.payload); i++)
            assert(((uint8_t *)&job.payload)[i] == 0);
        assert(fj_state_unlock("testpass1"));
        assert(fj_state_cwk(after));
        assert(memcmp(before, after, sizeof(before)) == 0);
    }
}

static void test_kdf_failure_cancels_jobs(void) {
    const struct { fj_job_kind_t kind; unsigned phases; } cases[] = {
        {FJ_JOB_SETPASS,2}, {FJ_JOB_UNLOCK,2}, {FJ_JOB_SETPUK,2},
        {FJ_JOB_UNLOCKPUK,2}, {FJ_JOB_VERIFY_PUK,1}, {FJ_JOB_BACKUP,1},
        {FJ_JOB_RESTORE,5}
    };
    for (unsigned c=0; c<sizeof(cases)/sizeof(cases[0]); c++) {
        for (unsigned phase=0; phase<cases[c].phases; phase++) {
            reset_fixture();
            assert(fj_state_set_passphrase("testpass1"));
            assert(fj_state_unlock("testpass1"));
            assert(fj_state_set_puk("recovery-code"));
            assert(fj_state_backup_write("backup-pass"));
            uint8_t old_hash[32], old_master[32], after[32];
            memcpy(old_hash, stored_pin,32);
            assert(fj_state_cwk(old_master));
            fj_security_t old_security=security;
            fj_job_kind_t kind=cases[c].kind;
            const char *secret = kind==FJ_JOB_UNLOCK ? "testpass1" :
                (kind==FJ_JOB_UNLOCKPUK || kind==FJ_JOB_VERIFY_PUK) ? "recovery-code" :
                kind==FJ_JOB_RESTORE ? "backup-pass" : "replacement-secret";
            fj_state_job_t job;
            fj_state_job_start(&job,kind,secret,"replacement-pass","replacement-puk");
            while (job.phase<phase) assert(fj_state_job_step(&job));
            /* Model a failed SHA operation in the active KDF. */
            job.kdf[phase].failed=true;
            job.kdf[phase].running=false;
            memset(job.kdf[phase].out,0xa5,32);
            assert(!fj_state_job_step(&job));
            assert(job.result==FJ_RES_ERR);
            assert(memcmp(old_hash,stored_pin,32)==0);
            assert(memcmp(&old_security,&security,sizeof(security))==0);
            assert(backup_writes==1);
            assert(fj_state_cwk(after));
            assert(memcmp(old_master,after,32)==0);
            for (size_t i=0;i<sizeof(job.kdf);i++)
                assert(((uint8_t *)job.kdf)[i]==0);
            fj_state_lock();
            assert(fj_state_unlock("testpass1"));
            assert(fj_state_unlock_puk("recovery-code")==FJ_PUK_OK);
        }
    }
}

int main(void) {
    test_kdf_failure_cancels_jobs();
    test_restore_cancelled_each_phase();
    test_lock_cancels_secret_jobs();
    test_completed_job_is_scrubbed();
    test_retry_domain_split();

    test_pin_block_and_puk_recovery();
    test_auto_lock_closes_disk();
    test_wrong_puk_factory_wipes_live_state();
    test_wipe_failure_halts_after_forgetting_live_keys();
    test_wrong_puk_wipe_failure_halts();
    test_profile_erase_consistent();
    test_brute_force_delay_backoff();
    test_master_key_at_rest();
    test_puk_sets_new_pin_preserves_keys();
    test_backup_restore();
    test_restore_v2_backup();
    puts("security host tests: ok");
    return 0;
}
