#pragma once
#include "keys.h"
#include <string.h>

_Static_assert(sizeof(bool)==1,"combined backup requires one-byte bool fields");
static inline bool bool_byte_valid(const bool *p) {
    uint8_t value; memcpy(&value,p,1); return value<=1;
}
static inline bool fj_backup_keys_valid(const fj_backup_payload_t *p) {
    if (!p || p->active_profile_valid!=1 || p->active_profile>=FJ_NUM_PROFILES) return false;
    for (unsigned i=0;i<FJ_NUM_PROFILES;i++) {
        if (!bool_byte_valid(&p->profiles[i].in_use)) return false;
        if (p->profiles[i].in_use && !memchr(p->profiles[i].name,0,sizeof(p->profiles[i].name))) return false;
    }
    if (!p->profiles[p->active_profile].in_use) return false;
    for (unsigned i=0;i<FJ_CTAP2_CREDS;i++) {
        const fj_ctap2_cred_t *c=&p->ctap2[i];
        if (!bool_byte_valid(&c->in_use) || !bool_byte_valid(&c->resident)) return false;
        if (c->in_use && (c->profile_id>=FJ_NUM_PROFILES || !p->profiles[c->profile_id].in_use ||
                          c->rp_len>FJ_RP_MAX || c->user_id_len>FJ_USER_ID_LEN)) return false;
    }
    return true;
}
