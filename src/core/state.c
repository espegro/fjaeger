/*
 * Fjaeger - core state machine.
 */
#include <string.h>

#include "state.h"
#include "crypto.h"
#include "keys.h"
#include "backup_validation.h"
#include "job.h"
#include "msc_disk.h"
#include "ctap2.h"
#include "pin.h"
#include "rgb_led.h"
#include "factory_wipe.h"
#include "hmac_store.h"
#include "hmac_config.h"
#include "hmac_runtime.h"
#include "combined_device_backup.h"
#include "combined_password_job.h"
#include "combined_device_restore.h"
#include "pico/time.h"

#define PIN_MIN_LEN 4
#define PIN_MAX_LEN 32

/* The unlock passphrase can be longer than a FIDO PIN; it is the primary
 * secret that protects the master key M. */
#define PASS_MIN_LEN 8
#define PASS_MAX_LEN 64

/* PBKDF2-SHA256 of the unlock passphrase (with its salt) loaded from /
 * persisted to the flash store. The passphrase protects the master key M. It
 * is independent of the CTAP2 PIN (which only authenticates the CTAP2 client
 * PIN protocol), so a fast brute-force of the CTAP2 verifier cannot recover
 * the passphrase that unwraps M. */
static uint8_t pass_hash[FJ_HASH_LEN];
static uint8_t pass_salt[FJ_PIN_SALT_LEN];
static bool pass_configured = false;

/* The 16-byte CTAP2 client-PIN verifier (LEFT(SHA-256(pin),16)), independent
 * of the unlock passphrase. Used only by the CTAP2 clientPIN protocol. */
static uint8_t ctap2_pin_verifier[16];
static bool ctap2_pin_configured = false;

/* The master key M, held in RAM only while the device is unlocked. It wraps
 * every CTAP2 credential private key at rest. It can be recovered by either
 * the device PIN or the recovery PUK; it is wiped on lock. */
static uint8_t master[32];
static bool master_available = false;

static fj_state_t state = FJ_STATE_LOCKED;
static uint32_t timeout_sec = FJ_DEFAULT_TIMEOUT_SEC;
static absolute_time_t unlock_since;
static bool have_unlock_time = false;
static uint32_t lock_epoch = 0;

/* Brute-force delay gate: exponential backoff on failed attempts, tracked
 * independently for the PIN, PUK and disk PIN. The delay is RAM-only and
 * based on the monotonic microsecond counter, so it cannot be reset by a
 * reboot, but never persists beyond power-off. */
#define BRUTE_BASE_DELAY_US 2000000u   /* 2 s after the first failure */
#define BRUTE_MAX_DELAY_US  30000000u  /* 30 s cap */
#define BRUTE_CTX_COUNT 4
static uint32_t brute_fail_count[BRUTE_CTX_COUNT];
static absolute_time_t brute_allowed_at[BRUTE_CTX_COUNT];

static fj_brute_ctx_t brute_ctx_index(fj_brute_ctx_t ctx) {
    return ctx;
}

void fj_state_init(void) {
    state = FJ_STATE_LOCKED;
    pass_configured = fj_keys_passphrase_configured();
    if (pass_configured)
        fj_keys_get_passphrase(pass_hash, pass_salt);
    ctap2_pin_configured = fj_keys_ctap2_pin_configured();
    if (ctap2_pin_configured)
        fj_keys_get_ctap2_pin(ctap2_pin_verifier);
    timeout_sec = FJ_DEFAULT_TIMEOUT_SEC;
    (void)fj_keys_get_timeout(&timeout_sec);
    have_unlock_time = false;
    /* The device starts locked, so no master key is available until it is
     * unlocked with the passphrase or PUK. */
    fj_secure_zero(master, sizeof(master));
    master_available = false;
}

fj_state_t fj_state_get(void) {
    return state;
}
uint32_t fj_state_session_epoch(void) { return lock_epoch; }

bool fj_state_pin_configured(void) {
    return pass_configured;
}

bool fj_state_ctap2_pin_configured(void) {
    return ctap2_pin_configured;
}

/* Cooperative (resumable) job API, implemented at the end of this file. The
 * firmware console drives these piecewise from the main loop so USB is
 * serviced between KDF chunks; the synchronous public functions below run the
 * same jobs to completion (used by host tests and non-USB callers). */
void fj_state_job_start(fj_state_job_t *j, fj_job_kind_t kind,
                        const char *a1, const char *a2, const char *a3);
bool fj_state_job_step(fj_state_job_t *j);

/* Shared job buffer for the synchronous API (not re-entrant). */
static fj_state_job_t sync_job;
static void state_job_scrub(fj_state_job_t *j);

static bool state_job_sync(fj_state_job_t *j) {
    while (j->busy) fj_state_job_step(j);
    bool ok = j->result == FJ_RES_OK;
    state_job_scrub(j); /* also covers validation failures in job_start_*() */
    return ok;
}


bool fj_state_set_passphrase(const char *passphrase) {
    /* The initial passphrase can be set on an unconfigured device. Changing
     * an existing passphrase requires the device to have been unlocked first
     * (so the master key is available to re-wrap). */
    fj_state_job_start(&sync_job, FJ_JOB_SETPASS, passphrase, NULL, NULL);
    return state_job_sync(&sync_job);
}

/* Set the CTAP2 client PIN (independent of the unlock passphrase). Stored as
 * LEFT(SHA-256(pin),16) for the CTAP2 clientPIN protocol. Requires the device
 * unlocked. Does not touch the master key. */
bool fj_state_set_ctap2_pin(const char *pin) {
    size_t len = strlen(pin);
    if (len < PIN_MIN_LEN || len > PIN_MAX_LEN) return false;
    if (state != FJ_STATE_UNLOCKED) return false;

    uint8_t sha[FJ_HASH_LEN];
    fj_sha256((const uint8_t *)pin, len, sha);
    if (!fj_keys_set_ctap2_pin(sha)) {
        fj_secure_zero(sha, sizeof(sha));
        return false;
    }
    memcpy(ctap2_pin_verifier, sha, 16);
    fj_secure_zero(sha, sizeof(sha));
    ctap2_pin_configured = true;
    fj_state_brute_success(FJ_BRUTE_CTAP);
    fj_pin_reset_token();
    return true;
}

/* Verify the CTAP2 client PIN verifier (LEFT(SHA-256(pin),16)) supplied by
 * the CTAP2 clientPIN protocol. Returns true if it matches the configured
 * CTAP2 PIN. With no CTAP2 PIN set, accepts anything (dummy mode). */
bool fj_state_ctap2_verify(const uint8_t verifier[16]) {
    if (!ctap2_pin_configured) return true;   /* dummy mode */
    uint8_t acc = 0;
    for (int i = 0; i < 16; i++) acc |= ctap2_pin_verifier[i] ^ verifier[i];
    return acc == 0;
}

void fj_state_lock(void) {
    lock_epoch++;
    /* The device lock is the security boundary for every subsystem. */
    fj_msc_lock();
    fj_led_pin_lock();
    fj_secure_zero(master, sizeof(master));
    master_available = false;
    /* A lock is a complete security-session boundary: invalidate the CTAP2
     * pinUvAuthToken and any in-progress resident-discovery/credential-
     * management cursors so no stale state can be reused across a lock
     * (FJ-008). */
    fj_pin_reset_token();
    fj_ctap2_invalidate_discovery();
    state = FJ_STATE_LOCKED;
    have_unlock_time = false;
}

bool fj_state_profile_erase(unsigned profile_id) {
    /* Reject invalid erasures before touching the cache. After the store
     * accepts the deletion, purge the cache before the next deferred flush. */
    if (!fj_keys_profile_erase(profile_id)) return false;
    fj_ctap2_forget_profile(profile_id);
    return true;
}

bool fj_state_unlock(const char *passphrase) {
    fj_state_job_start(&sync_job, FJ_JOB_UNLOCK, passphrase, NULL, NULL);
    return state_job_sync(&sync_job);
}

/* True when the unlock passphrase is currently blocked and needs a PUK. */
bool fj_state_pass_blocked(void) {
    fj_security_t sec;
    return fj_keys_get_security(&sec) && sec.pass_blocked;
}

void fj_state_factory_reset(void) {
    lock_epoch++;
    /* Flush and destroy live material before erasing its persistent copy. */
    fj_msc_lock();
    fj_msc_force_lock();
    fj_ctap2_forget_all();
    fj_pin_reset_token();
    fj_hmac_runtime_forget();
    fj_hmac_store_forget_ram();
    fj_hmac_config_forget_ram();
    fj_keys_forget_ram();
    fj_secure_zero(pass_hash, sizeof(pass_hash));
    fj_secure_zero(pass_salt, sizeof(pass_salt));
    fj_secure_zero(ctap2_pin_verifier, sizeof(ctap2_pin_verifier));
    fj_secure_zero(master, sizeof(master));
    master_available = false;
    pass_configured = false;
    ctap2_pin_configured = false;
    state = FJ_STATE_LOCKED;
    have_unlock_time = false;
    timeout_sec = FJ_DEFAULT_TIMEOUT_SEC;
    /* Never report success or resume service if intent, erase, verification,
     * or post-wipe initialization fails. Boot recovery handles WIPING. */
    if (!fj_factory_wipe_start()) fj_factory_wipe_halt();
    fj_keys_init();
    if (!fj_keys_ready()) fj_factory_wipe_halt();
    if (!fj_hmac_store_init()) fj_factory_wipe_halt();
    memset(brute_fail_count,0,sizeof(brute_fail_count));
    memset(brute_allowed_at,0,sizeof(brute_allowed_at));
}

bool fj_state_cwk(uint8_t out[32]) {
    if (state != FJ_STATE_UNLOCKED || !master_available) return false;
    memcpy(out, master, 32);
    return true;
}

fj_puk_result_t fj_state_verify_puk(const char *puk) {
    fj_state_job_start(&sync_job, FJ_JOB_VERIFY_PUK, puk, NULL, NULL);
    state_job_sync(&sync_job);
    switch (sync_job.result) {
        case FJ_RES_OK:     return FJ_PUK_OK;
        case FJ_RES_NO_PUK: return FJ_PUK_UNSET;
        case FJ_RES_WIPED:  return FJ_PUK_WIPED;
        default:            return FJ_PUK_WRONG;
    }
}

fj_puk_result_t fj_state_unlock_puk(const char *puk) {
    fj_state_job_start(&sync_job, FJ_JOB_UNLOCKPUK, puk, NULL, NULL);
    state_job_sync(&sync_job);
    switch (sync_job.result) {
        case FJ_RES_OK:     return FJ_PUK_OK;
        case FJ_RES_NO_PUK: return FJ_PUK_UNSET;
        case FJ_RES_WIPED:  return FJ_PUK_WIPED;
        default:            return FJ_PUK_WRONG;
    }
}

/* Provision (or change) the recovery PUK. Requires the device to be
 * unlocked. Returns true on success. */
bool fj_state_set_puk(const char *puk) {
    fj_state_job_start(&sync_job, FJ_JOB_SETPUK, puk, NULL, NULL);
    return state_job_sync(&sync_job);
}

bool fj_state_set_timeout(uint32_t seconds) {
    if (!fj_keys_set_timeout(seconds)) return false;
    timeout_sec = seconds;
    if (state == FJ_STATE_UNLOCKED && seconds > 0) {
        unlock_since = get_absolute_time();
        have_unlock_time = true;
    } else {
        have_unlock_time = false;
    }
    return true;
}

uint32_t fj_state_timeout(void) {
    return timeout_sec;
}

void fj_state_tick(void) {
    if (state != FJ_STATE_UNLOCKED) return;
    if (timeout_sec == 0 || !have_unlock_time) return;

    if (absolute_time_diff_us(unlock_since, get_absolute_time()) >=
        (int64_t)timeout_sec * 1000000) {
        fj_state_lock();
    }
}

/* A passphrase attempt is permitted only when any previous backoff delay has
 * elapsed. */
bool fj_state_brute_ok(fj_brute_ctx_t ctx) {
    int c = brute_ctx_index(ctx);
    return absolute_time_diff_us(brute_allowed_at[c], get_absolute_time()) >= 0;
}

/* Record a failed attempt and grow the delay exponentially up to a cap. */
void fj_state_brute_failure(fj_brute_ctx_t ctx) {
    int c = brute_ctx_index(ctx);
    brute_fail_count[c]++;
    uint32_t delay = BRUTE_BASE_DELAY_US;
    for (uint32_t i = 1; i < brute_fail_count[c] && delay < BRUTE_MAX_DELAY_US; i++) {
        if (delay > BRUTE_MAX_DELAY_US / 2) { delay = BRUTE_MAX_DELAY_US; break; }
        delay *= 2;
    }
    if (delay > BRUTE_MAX_DELAY_US) delay = BRUTE_MAX_DELAY_US;
    brute_allowed_at[c] = get_absolute_time() + (absolute_time_t)delay;
}

/* A correct passphrase clears the accumulated backoff for its context. */
void fj_state_brute_success(fj_brute_ctx_t ctx) {
    int c = brute_ctx_index(ctx);
    brute_fail_count[c] = 0;
    brute_allowed_at[c] = 0;
}

/* ------------------------------------------------------------------ */
/* Backup / restore                                                    */
/* ------------------------------------------------------------------ */
#define BACKUP_MAGIC    0x464A4255u   /* "FJBU" */
#define BACKUP_VERSION  3u
#define BACKUP_SALT_LEN 16
#define BACKUP_NONCE_LEN 12
#define BACKUP_TAG_LEN  16
/* Header before the ciphertext: magic(4) || version(1) || salt(16) || nonce(12).
 * The AES-GCM tag follows the ciphertext. */
#define BACKUP_HEADER   (4 + 1 + BACKUP_SALT_LEN + BACKUP_NONCE_LEN)
#define BACKUP_TOTAL(payload_sz) (BACKUP_HEADER + (payload_sz) + BACKUP_TAG_LEN)

_Static_assert(BACKUP_TOTAL(sizeof(fj_backup_payload_t)) <= FJ_BLOB_MAX,
               "backup payload must fit the cooperative-job blob");
_Static_assert(BACKUP_TOTAL(sizeof(fj_backup_payload_t)) <= FJ_MSC_BACKUP_MAX,
               "backup payload must fit the MSC backup file");
_Static_assert(FJ_COMBINED_PASSWORD_SIZE <= FJ_BLOB_MAX && FJ_COMBINED_PASSWORD_SIZE <= FJ_MSC_BACKUP_MAX,
               "combined backup must fit the job and MSC buffers");

/* Backup file on the disk: magic(4) || version(1) || salt(16) || nonce(12)
 * || tag(16) || AES-GCM(payload). The key is PBKDF2(password, salt). */
bool fj_state_backup_write(const char *password) {
    fj_state_job_start(&sync_job, FJ_JOB_BACKUP, password, NULL, NULL);
    return state_job_sync(&sync_job);
}

bool fj_state_backup_restore(const char *password, const char *new_pass,
                             const char *new_puk) {
    fj_state_job_start(&sync_job, FJ_JOB_RESTORE, password, new_pass, new_puk);
    return state_job_sync(&sync_job);
}

/* ------------------------------------------------------------------ */
/* Cooperative job implementations                                     */
/*                                                                     */
/* Each job owns resumable fj_kdf contexts and advances a bounded amount
 * of PBKDF2 per fj_state_job_step() call. The firmware console pulls the
 * job from the main loop, so the normal top-of-loop tud_task() keeps USB
 * alive during the multi-second derivations. Finalisation (flash A/B
 * commit) happens entirely within one step so the store is never held open
 * across ticks.                                                    */
/* ------------------------------------------------------------------ */

/* Advance the current KDF by one bounded chunk. Returns true once the
 * derivation has finished. */
static bool kdf_chunk_done(fj_kdf_t *k) {
    unsigned n = 0;
    while (k->running && n++ < FJ_JOB_KDF_CHUNK) fj_kdf_step(k);
    return !k->running && !k->failed;
}

static bool job_begin_kdf(fj_state_job_t *j, unsigned slot,
                          const char *secret, const uint8_t salt[16]) {
    return fj_kdf_begin(&j->kdf[slot], (const uint8_t *)secret,
                        strlen(secret), salt, 16, FJ_PBKDF2_ITERATIONS);
}

/* SETPASS ----------------------------------------------------------------- */
static void job_start_setpass(fj_state_job_t *j, const char *a1) {
    size_t len = strlen(a1);
    if (len < PASS_MIN_LEN || len > PASS_MAX_LEN) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    if (pass_configured && state != FJ_STATE_UNLOCKED) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    fj_random(j->salt[0], 16);
    fj_random(j->salt[1], 16);
    if (fj_keys_master_key_set() && !master_available) {
        j->result = FJ_RES_ERR; j->busy = false; return;
    }
    if (!job_begin_kdf(j, 0, a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
    j->phase = 0;
}

static void job_run_setpass(fj_state_job_t *j) {
    if (j->phase == 0) {
        if (!kdf_chunk_done(&j->kdf[0])) return;
        if (!job_begin_kdf(j, 1, j->a1, j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 1;
        return;
    }
    if (!kdf_chunk_done(&j->kdf[1])) return;
    uint8_t enc[32];
    /* A first SETPASS leaves the device locked. Keep the new master local. */
    if (master_available) memcpy(enc, master, sizeof(enc));
    else fj_random(enc, sizeof(enc));
    for (int i = 0; i < 32; i++) enc[i] ^= j->kdf[1].out[i];
    fj_store_begin();
    if (!fj_keys_set_passphrase(j->kdf[0].out, j->salt[0])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
    if (!fj_keys_set_master_pin_wrap(enc, j->salt[1])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
    j->result = fj_store_commit() ? FJ_RES_OK : FJ_RES_ERR;
    if (j->result == FJ_RES_OK) {
        pass_configured = true;
        memcpy(pass_hash, j->kdf[0].out, 32);
        memcpy(pass_salt, j->salt[0], 16);
    }
    j->busy = false;
}

/* UNLOCK ------------------------------------------------------------------ */
static void job_start_unlock(fj_state_job_t *j, const char *a1) {
    if (!pass_configured) { j->result = FJ_RES_BAD_PIN; j->busy = false; return; }
    fj_security_t sec;
    if (!fj_keys_get_security(&sec)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    if (sec.pass_blocked) { j->result = FJ_RES_BLOCKED; j->busy = false; return; }
    if (!fj_state_brute_ok(FJ_BRUTE_PASS)) { j->result = FJ_RES_BAD_PIN; j->busy = false; return; }
    if (!job_begin_kdf(j, 0, a1, pass_salt)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    j->phase = 0;
}

static void job_run_unlock(fj_state_job_t *j) {
    if (j->phase == 0) {
        if (!kdf_chunk_done(&j->kdf[0])) return;
        uint8_t acc = 0;
        for (int i = 0; i < 32; i++) acc |= j->kdf[0].out[i] ^ pass_hash[i];
        if (acc) {
            fj_security_t sec;
            if (fj_keys_get_security(&sec)) {
                sec.pass_fail++;
                if (sec.pass_fail >= FJ_MAX_PASS_FAILS) sec.pass_blocked = 1;
                fj_keys_set_security(&sec);
            }
            fj_state_brute_failure(FJ_BRUTE_PASS);
            j->result = FJ_RES_BAD_PIN;
            j->busy = false;
            return;
        }
        fj_security_t sec;
        if (fj_keys_get_security(&sec)) {
            if (sec.pass_fail != 0 || sec.pass_blocked) {
                sec.pass_fail = 0; sec.pass_blocked = 0;
                fj_keys_set_security(&sec);
            }
        }
        fj_state_brute_success(FJ_BRUTE_PASS);
        if (!fj_keys_get_master_pin_wrap(j->enc[1], j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        if (!job_begin_kdf(j, 1, j->a1, j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 1;
        return;
    }
    if (!kdf_chunk_done(&j->kdf[1])) return;
    for (int i = 0; i < 32; i++) master[i] = j->enc[1][i] ^ j->kdf[1].out[i];
    master_available = true;
    state = FJ_STATE_UNLOCKED;
    unlock_since = get_absolute_time();
    have_unlock_time = true;
    fj_led_pin_unlock();
    j->result = FJ_RES_OK;
    j->busy = false;
}

/* SETPUK ------------------------------------------------------------------ */
static void job_start_setpuk(fj_state_job_t *j, const char *a1) {
    size_t len = strlen(a1);
    if (len < 8 || len > 64) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    if (state != FJ_STATE_UNLOCKED) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    fj_random(j->salt[0], 16);
    fj_random(j->salt[1], 16);
    if (!job_begin_kdf(j, 0, a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
    j->phase = 0;
}

static void job_run_setpuk(fj_state_job_t *j) {
    if (j->phase == 0) {
        if (!kdf_chunk_done(&j->kdf[0])) return;
        if (!job_begin_kdf(j, 1, j->a1, j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 1;
        return;
    }
    if (!kdf_chunk_done(&j->kdf[1])) return;
    uint8_t enc[32];
    for (int i = 0; i < 32; i++) enc[i] = master[i] ^ j->kdf[1].out[i];
    fj_store_begin();
    if (!fj_keys_set_puk(j->kdf[0].out, j->salt[0])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
    if (!fj_keys_set_master_puk_wrap(enc, j->salt[1])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
    j->result = fj_store_commit() ? FJ_RES_OK : FJ_RES_ERR;
    j->busy = false;
}

/* PUK verification shared by UNLOCKPUK and VERIFY_PUK. After deriving the
 * candidate over the stored salt it applies brute-force accounting (a fifth
 * wrong PUK triggers a factory wipe). Returns true if the PUK was correct. */
static bool puk_apply_verify(fj_state_job_t *j) {
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= j->kdf[0].out[i] ^ j->out[0][i];
    if (acc) {
        fj_security_t sec;
        if (!fj_keys_get_security(&sec)) { j->result = FJ_RES_ERR; j->busy = false; return false; }
        sec.puk_fail++;
        fj_state_brute_failure(FJ_BRUTE_PUK);
        if (sec.puk_fail >= FJ_MAX_PUK_FAILS) {
            /* On a flash error the wipe halts; scrub the caller's PUK/KDF
             * workspace before entering that path as well as on success. */
            state_job_scrub(j);
            fj_state_factory_reset();
            j->result = FJ_RES_WIPED;
        } else {
            if (!fj_keys_set_security(&sec)) { j->result = FJ_RES_ERR; } else { j->result = FJ_RES_WRONG_PUK; }
        }
        j->busy = false;
        return false;
    }
    fj_security_t sec;
    if (fj_keys_get_security(&sec) && sec.puk_fail != 0) {
        sec.puk_fail = 0;
        fj_keys_set_security(&sec);
    }
    fj_state_brute_success(FJ_BRUTE_PUK);
    return true;
}

static void job_start_puk_verify(fj_state_job_t *j, const char *a1) {
    if (!fj_keys_puk_configured()) { j->result = FJ_RES_NO_PUK; j->busy = false; return; }
    if (!fj_state_brute_ok(FJ_BRUTE_PUK)) { j->result = FJ_RES_WRONG_PUK; j->busy = false; return; }
    if (!fj_keys_get_puk(j->out[0], j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
    if (!job_begin_kdf(j, 0, a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
    j->phase = 0;
}

/* Handles FJ_JOB_UNLOCKPUK and FJ_JOB_VERIFY_PUK. */
static void job_run_puk(fj_state_job_t *j) {
    if (j->phase == 0) {
        if (!kdf_chunk_done(&j->kdf[0])) return;
        if (!puk_apply_verify(j)) return;
        if (j->kind == FJ_JOB_VERIFY_PUK) {
            j->result = FJ_RES_OK;
            j->busy = false;
            return;
        }
        /* UNLOCKPUK: recover the master key with the PUK. */
        if (!fj_keys_get_master_puk_wrap(j->enc[1], j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        if (!job_begin_kdf(j, 1, j->a1, j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 1;
        return;
    }
    if (!kdf_chunk_done(&j->kdf[1])) return;
    for (int i = 0; i < 32; i++) master[i] = j->enc[1][i] ^ j->kdf[1].out[i];
    master_available = true;
    fj_security_t sec;
    if (fj_keys_get_security(&sec)) {
        /* PUK recovery clears the passphrase and CTAP2 PIN locks; the disk
         * PIN lock is cleared separately via DISK UNBLOCK. */
        sec.pass_fail = 0; sec.pass_blocked = 0;
        sec.ctap_pin_fail = 0; sec.ctap_pin_blocked = 0;
        fj_keys_set_security(&sec);
    }
    fj_state_brute_success(FJ_BRUTE_PASS);
    fj_state_brute_success(FJ_BRUTE_CTAP);
    state = FJ_STATE_UNLOCKED;
    unlock_since = get_absolute_time();
    have_unlock_time = true;
    fj_led_pin_unlock();
    j->result = FJ_RES_OK;
    j->busy = false;
}

/* BACKUP ------------------------------------------------------------------ */
static void job_start_backup(fj_state_job_t *j, const char *a1) {
    size_t len = strlen(a1);
    j->combined_backup = !fj_hmac_store_legacy_backup_safe();
    if (j->combined_backup && !fj_hmac_runtime_enabled()) { j->result = FJ_RES_ERR; j->busy = false; return; }
    if (state != FJ_STATE_UNLOCKED || !master_available) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    if (len < 8 || len > 64) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    if (!fj_msc_is_ready()) { j->result = FJ_RES_DRIVE; j->busy = false; return; }
    fj_random(j->salt[0], 16);
    fj_random(j->nonce[0], 12);
    if (!job_begin_kdf(j, 0, a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
    j->phase = 0;
}

static void job_run_backup(fj_state_job_t *j) {
    if (j->phase != 0 || !kdf_chunk_done(&j->kdf[0])) return;
    memset(&j->payload, 0, sizeof(j->payload));
    if (!fj_keys_backup_fill(&j->payload)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    memcpy(j->payload.master, master, sizeof(master));

    if (j->combined_backup) {
        bool ok=fj_combined_device_backup(&j->payload,j->kdf[0].out,j->salt[0],j->nonce[0],
                                          j->blob,sizeof(j->blob));
        j->result=ok && fj_msc_backup_write(j->blob,FJ_COMBINED_PASSWORD_SIZE) ? FJ_RES_OK : FJ_RES_ERR;
        j->busy=false;
        return;
    }

    size_t p = 0;
    uint32_t magic = BACKUP_MAGIC;
    memcpy(j->blob + p, &magic, 4); p += 4;
    j->blob[p++] = (uint8_t)BACKUP_VERSION;
    memcpy(j->blob + p, j->salt[0], BACKUP_SALT_LEN); p += BACKUP_SALT_LEN;
    memcpy(j->blob + p, j->nonce[0], BACKUP_NONCE_LEN); p += BACKUP_NONCE_LEN;

    uint8_t tag[BACKUP_TAG_LEN];
    if (!fj_aes_gcm_encrypt(j->kdf[0].out, j->nonce[0],
                            (const uint8_t *)&j->payload, sizeof(j->payload),
                            j->blob + p, tag)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    memcpy(j->blob + p + sizeof(j->payload), tag, BACKUP_TAG_LEN);

    j->result = fj_msc_backup_write(j->blob, BACKUP_TOTAL(sizeof(j->payload)))
                ? FJ_RES_OK : FJ_RES_ERR;
    j->busy = false;
}

/* RESTORE ----------------------------------------------------------------- */
static void job_start_restore(fj_state_job_t *j, const char *a1, const char *a2,
                              const char *a3) {
    size_t pw = strlen(a1), np = strlen(a2), npr = strlen(a3);
    if (pw < 8 || pw > 64 || np < PASS_MIN_LEN || np > PASS_MAX_LEN ||
        npr < 8 || npr > 64) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
    if (!fj_msc_is_ready()) { j->result = FJ_RES_DRIVE; j->busy = false; return; }
    if (!fj_msc_backup_read(j->blob, sizeof(j->blob), &j->blob_len)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    if (j->blob_len == FJ_COMBINED_PASSWORD_SIZE && !memcmp(j->blob,"FJCP",4)) {
        if (!fj_hmac_runtime_enabled() || j->blob[4]!=1 || j->blob[5] || j->blob[6] || j->blob[7]) {
            j->result=FJ_RES_ERR; j->busy=false; return;
        }
        j->combined_restore=true;
        memcpy(j->salt[0],j->blob+8,16);
        if (!job_begin_kdf(j,0,a1,j->salt[0])) { j->result=FJ_RES_ERR; j->busy=false; return; }
        j->phase=0; return;
    }
    if (!fj_hmac_store_legacy_backup_safe()) { j->result=FJ_RES_ERR; j->busy=false; return; }
    if (j->blob_len < BACKUP_TOTAL(0)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    uint32_t magic;
    memcpy(&magic, j->blob, 4);
    bool valid_v2 = j->blob[4] == 2u && j->blob_len == BACKUP_TOTAL(sizeof(fj_backup_payload_v2_t));
    bool valid_v3 = j->blob[4] == BACKUP_VERSION && j->blob_len == BACKUP_TOTAL(sizeof(fj_backup_payload_t));
    if (magic != BACKUP_MAGIC || (!valid_v2 && !valid_v3)) { j->result = FJ_RES_ERR; j->busy = false; return; }
    memcpy(j->salt[0], j->blob + 5, BACKUP_SALT_LEN);
    memcpy(j->nonce[0], j->blob + 5 + BACKUP_SALT_LEN, BACKUP_NONCE_LEN);
    if (!job_begin_kdf(j, 0, a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
    j->phase = 0;
}

static void job_run_restore(fj_state_job_t *j) {
    switch (j->phase) {
    case 0:
        if (!kdf_chunk_done(&j->kdf[0])) return;
        if (j->combined_restore) {
            if (!fj_combined_device_restore_prepare(j->blob,j->blob_len,j->kdf[0].out,&j->payload)) {
                j->result=FJ_RES_ERR; j->busy=false; return;
            }
            goto restore_derive;
        }
        size_t payload_len = j->blob[4] == 2u ? sizeof(fj_backup_payload_v2_t) : sizeof(j->payload);
        if (!fj_aes_gcm_decrypt(j->kdf[0].out, j->nonce[0],
                                j->blob + BACKUP_HEADER + payload_len,
                                j->blob + BACKUP_HEADER, payload_len,
                                j->blob + BACKUP_HEADER)) {
            j->result = FJ_RES_ERR; j->busy = false; return;
        }
        if (j->blob[4] == 2u) {
            const fj_backup_payload_v2_t *legacy = (const void *)(j->blob + BACKUP_HEADER);
            memset(&j->payload, 0, sizeof(j->payload));
            memcpy(j->payload.master, legacy->master, sizeof(legacy->master));
            memcpy(j->payload.ctap2, legacy->ctap2, sizeof(legacy->ctap2));
            memcpy(j->payload.profiles, legacy->profiles, sizeof(legacy->profiles));
            j->payload.active_profile = legacy->active_profile;
            j->payload.active_profile_valid = legacy->active_profile_valid;
        } else {
            memcpy(&j->payload, j->blob + BACKUP_HEADER, sizeof(j->payload));
        }
        if (!fj_backup_keys_valid(&j->payload)) {
            j->result = FJ_RES_ERR; j->busy = false; return;
        }
restore_derive:
        fj_random(j->salt[1], 16);
        fj_random(j->salt[2], 16);
        fj_random(j->salt[3], 16);
        fj_random(j->salt[4], 16);
        if (!job_begin_kdf(j, 1, j->a2, j->salt[1])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 1; return;
    case 1:
        if (!kdf_chunk_done(&j->kdf[1])) return;
        if (!job_begin_kdf(j, 2, j->a2, j->salt[2])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 2; return;
    case 2:
        if (!kdf_chunk_done(&j->kdf[2])) return;
        if (!job_begin_kdf(j, 3, j->a3, j->salt[3])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 3; return;
    case 3:
        if (!kdf_chunk_done(&j->kdf[3])) return;
        if (!job_begin_kdf(j, 4, j->a3, j->salt[4])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 4; return;
    case 4:
        if (!kdf_chunk_done(&j->kdf[4])) return;
        if (j->combined_restore) {
            fj_restore_wraps_t wraps={0};
            uint8_t root_salt[16],root_nonce[12],txid[16];
            memcpy(wraps.pass_hash,j->kdf[1].out,32); memcpy(wraps.pass_salt,j->salt[1],16);
            memcpy(wraps.pass_wrap_key,j->kdf[2].out,32); memcpy(wraps.pass_wrap_salt,j->salt[2],16);
            memcpy(wraps.puk_hash,j->kdf[3].out,32); memcpy(wraps.puk_salt,j->salt[3],16);
            memcpy(wraps.puk_wrap_key,j->kdf[4].out,32); memcpy(wraps.puk_wrap_salt,j->salt[4],16);
            fj_random(root_salt,sizeof(root_salt)); fj_random(root_nonce,sizeof(root_nonce)); fj_random(txid,sizeof(txid));
            /* Main-core synchronous commit: do not pump USB or other tasks.
             * Drop all old session state before changing either store. */
            fj_state_lock(); fj_msc_force_lock(); fj_ctap2_forget_all();
            bool ok=fj_combined_device_restore_commit(&j->payload,&wraps,root_salt,root_nonce,txid);
            fj_secure_zero(&wraps,sizeof(wraps)); fj_secure_zero(root_salt,sizeof(root_salt));
            fj_secure_zero(root_nonce,sizeof(root_nonce)); fj_secure_zero(txid,sizeof(txid));
            if (!ok) fj_factory_wipe_halt(); /* boot must recover the journal */
            fj_state_init(); fj_ctap2_init();
            if (!fj_hmac_runtime_init(NULL,true,0)) fj_factory_wipe_halt();
            j->result=FJ_RES_OK; j->busy=false; return;
        }
        {
            uint8_t enc1[32], enc2[32];
            for (int i = 0; i < 32; i++) {
                enc1[i] = j->payload.master[i] ^ j->kdf[2].out[i];
                enc2[i] = j->payload.master[i] ^ j->kdf[4].out[i];
            }
            fj_store_begin();
            if (!fj_keys_backup_restore(&j->payload)) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
            if (!fj_keys_set_passphrase(j->kdf[1].out, j->salt[1])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
            if (!fj_keys_set_master_pin_wrap(enc1, j->salt[2])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
            if (!fj_keys_set_puk(j->kdf[3].out, j->salt[3])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
            if (!fj_keys_set_master_puk_wrap(enc2, j->salt[4])) { fj_store_abort(); j->result = FJ_RES_ERR; j->busy = false; return; }
            if (!fj_store_commit()) { j->result = FJ_RES_ERR; j->busy = false; return; }
            memcpy(master, j->payload.master, sizeof(master));
            master_available = true;
            pass_configured = true;
            memcpy(pass_hash, j->kdf[1].out, 32);
            memcpy(pass_salt, j->salt[1], 16);
            fj_ctap2_forget_all();
            fj_ctap2_init();
            state = FJ_STATE_UNLOCKED;
            unlock_since = get_absolute_time();
            have_unlock_time = true;
            j->result = FJ_RES_OK;
            j->busy = false;
        }
        return;
    }
}

/* Dispatch ----------------------------------------------------------------- */
void fj_state_job_start(fj_state_job_t *j, fj_job_kind_t kind,
                        const char *a1, const char *a2, const char *a3) {
    fj_secure_zero(j, sizeof(*j));
    j->kind = kind;
    j->result = FJ_RES_ERR;
    j->busy = true;
    j->lock_epoch = lock_epoch;
    if ((a1 && strlen(a1) >= sizeof(j->a1)) ||
        (a2 && strlen(a2) >= sizeof(j->a2)) ||
        (a3 && strlen(a3) >= sizeof(j->a3))) {
        j->result = FJ_RES_BAD_SECRET; j->busy = false; return;
    }
    if (a1) { strncpy(j->a1, a1, sizeof(j->a1) - 1); j->a1[sizeof(j->a1) - 1] = '\0'; }
    if (a2) { strncpy(j->a2, a2, sizeof(j->a2) - 1); j->a2[sizeof(j->a2) - 1] = '\0'; }
    if (a3) { strncpy(j->a3, a3, sizeof(j->a3) - 1); j->a3[sizeof(j->a3) - 1] = '\0'; }

    switch (kind) {
    case FJ_JOB_SETPASS:    job_start_setpass(j, j->a1); break;
    case FJ_JOB_UNLOCK:     job_start_unlock(j, j->a1); break;
    case FJ_JOB_SETPUK:     job_start_setpuk(j, j->a1); break;
    case FJ_JOB_UNLOCKPUK:
    case FJ_JOB_VERIFY_PUK: job_start_puk_verify(j, j->a1); break;
    case FJ_JOB_BACKUP:     job_start_backup(j, j->a1); break;
    case FJ_JOB_RESTORE:    job_start_restore(j, j->a1, j->a2, j->a3); break;
    default:                j->result = FJ_RES_ERR; j->busy = false; break;
    }
}

/* Retain only the non-secret completion status needed by the console/caller. */
static void state_job_scrub(fj_state_job_t *j) {
    if (j->combined_restore) fj_combined_device_restore_cancel();
    fj_job_kind_t kind = j->kind;
    fj_job_result_t result = j->result;
    fj_secure_zero(j, sizeof(*j));
    j->kind = kind;
    j->result = result;
}

void fj_state_job_cancel(fj_state_job_t *j) {
    if (!j) return;
    j->result=FJ_RES_ERR;
    j->busy=false;
    state_job_scrub(j);
}

bool fj_state_job_step(fj_state_job_t *j) {
    if (!j->busy) {
        state_job_scrub(j);
        return false;
    }
    if (j->lock_epoch != lock_epoch ||
        (j->kind == FJ_JOB_RESTORE && (j->combined_restore ? !fj_hmac_runtime_enabled() :
                                      !fj_hmac_store_legacy_backup_safe())) ||
        (j->kind == FJ_JOB_BACKUP &&
         (j->combined_backup ? !fj_hmac_runtime_enabled() : !fj_hmac_store_legacy_backup_safe())) ||
        ((j->kind == FJ_JOB_SETPASS || j->kind == FJ_JOB_SETPUK ||
          j->kind == FJ_JOB_BACKUP) && pass_configured &&
         (state != FJ_STATE_UNLOCKED || !master_available)) ||
        (j->kind == FJ_JOB_BACKUP && !fj_msc_is_ready()) ||
        (j->kind == FJ_JOB_RESTORE && !fj_msc_is_ready())) {
        j->result = FJ_RES_BAD_SECRET;
        j->busy = false;
        state_job_scrub(j);
        return false;
    }
    switch (j->kind) {
    case FJ_JOB_SETPASS:    job_run_setpass(j); break;
    case FJ_JOB_UNLOCK:     job_run_unlock(j); break;
    case FJ_JOB_SETPUK:     job_run_setpuk(j); break;
    case FJ_JOB_UNLOCKPUK:
    case FJ_JOB_VERIFY_PUK: job_run_puk(j); break;
    case FJ_JOB_BACKUP:     job_run_backup(j); break;
    case FJ_JOB_RESTORE:    job_run_restore(j); break;
    default:                j->result = FJ_RES_ERR; j->busy = false; break;
    }
    for (unsigned i = 0; i < sizeof(j->kdf) / sizeof(j->kdf[0]); i++) {
        if (j->kdf[i].failed) {
            j->result = FJ_RES_ERR;
            j->busy = false;
        }
    }
    if (!j->busy) {
        state_job_scrub(j);
        return false;
    }
    return true;
}
