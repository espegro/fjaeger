/*
 * Fjaeger - encrypted MSC drive backed by on-board flash.
 *
 * Presents a FAT16 volume backed by a dedicated partition in the on-board
 * 16 MB flash. Every 512-byte sector is encrypted with AES-128-XTS using a
 * permanent disk key (independent of the key slots) and the sector LBA as
 * the tweak. While the device is LOCKED the volume reports NOT_READY so the
 * host cannot mount it; the raw (encrypted) sectors remain in flash.
 *
 * The disk key is stored in the same flash store as the PIN/slots/CTAP2
 * records, so changing or erasing key slots no longer affects disk data.
 */
#include <stdint.h>

#include "tusb.h"

#include "msc_disk.h"
#include "keys.h"
#include "crypto.h"
#include "job.h"
#include "state.h"
#include "rgb_led.h"

#include "hardware/flash.h"
#include "hardware/sync.h"
#include "flash_layout.h"
#include "pico/time.h"

#if CFG_TUD_MSC

#define DISK_SECTOR_SIZE       512
#define DISK_BLOCK_SIZE        FLASH_SECTOR_SIZE   /* 4096 */
#define DISK_SECTORS_PER_BLOCK (DISK_BLOCK_SIZE / DISK_SECTOR_SIZE) /* 8 */

/* Partition: 12 MiB starting 1 MiB in, leaving room for firmware growth and
 * the store at the very end. DISK_FLASH_START is an OFFSET from XIP_BASE
 * (0x10000000). The absolute address comes from the linker script symbol
 * (fjaeger_memmap.ld), which also ASSERTs the firmware image ends before the
 * partition, so the two boundaries stay in sync. */
#ifndef DISK_FLASH_START
extern const char __flash_disk_start;
#define DISK_FLASH_START ((uint32_t)((uintptr_t)&__flash_disk_start - XIP_BASE))
#endif
#define DISK_FLASH_SIZE        0x00C00000u         /* 12 MiB */

/* The linker enforces the same boundary with __flash_disk_start. */
_Static_assert(0x00100000u + DISK_FLASH_SIZE <= FJ_HMAC_CONFIG_OFFSET,
               "MSC partition overlaps reserved stores");

#define DISK_TOTAL_BLOCKS      (DISK_FLASH_SIZE / DISK_BLOCK_SIZE)   /* 3072 */

/* A persistent CRC-32 table protects every 4 KiB data block against
 * corruption from power loss or tampering. The table is stored in clear
 * text in the last few blocks of the partition. */
#define CRC_TABLE_BLOCKS       4
#define CRCS_PER_BLOCK         (DISK_BLOCK_SIZE / 4)                 /* 1024 */
#define DISK_DATA_BLOCKS       (DISK_TOTAL_BLOCKS - CRC_TABLE_BLOCKS) /* 3068 */
#define DISK_TOTAL_SECTORS     (DISK_DATA_BLOCKS * DISK_SECTORS_PER_BLOCK) /* 24544 */
#define DISK_TABLE_START_BLOCK DISK_DATA_BLOCKS

_Static_assert(CRC_TABLE_BLOCKS <= 8,
               "CRC dirty-page bitmap must fit in uint8_t");

/* FAT16 geometry (computed at init). */
static uint16_t fat_sectors;
static uint32_t root_dir_lba;    /* first root-directory sector */
static uint32_t data_lba;        /* first data-cluster sector */
static uint32_t total_clusters;

static bool disk_ready = false;
static bool fs_initialised = false;
static bool disk_unlocked = false;   /* set once the disk PIN is verified */
static bool disk_io_error = false;
static bool disk_lock_pending = false;
static absolute_time_t lock_retry_at;

/* Permanent disk key (two AES-128 keys for XTS). */
static uint8_t disk_key[FJ_AES_KEY_BYTES];

static void make_tweak(uint32_t lba, uint8_t tweak[16]) {
    memset(tweak, 0, 16);
    tweak[0] = (uint8_t)(lba & 0xff);
    tweak[1] = (uint8_t)((lba >> 8) & 0xff);
    tweak[2] = (uint8_t)((lba >> 16) & 0xff);
    tweak[3] = (uint8_t)((lba >> 24) & 0xff);
}

static uint32_t block_index_for_lba(uint32_t lba) {
    return lba / DISK_SECTORS_PER_BLOCK;
}

/* Forward declarations (defined further below). */
static bool read_block_apply(uint32_t idx, uint8_t clear[DISK_BLOCK_SIZE]);
static bool write_block(uint32_t idx, const uint8_t clear[DISK_BLOCK_SIZE]);

/* ------------------------------------------------------------------ */
/* Integrity: a persistent CRC-32 per 4 KiB data block.               */
/* The table lives in clear text in the last CRC_TABLE_BLOCKS blocks   */
/* of the partition. A magic + count header marks a valid table.       */
/* ------------------------------------------------------------------ */
#define CRC_MAGIC 0x464A4352u /* "FJCR" */
#define CRC_HEADER_SIZE 8      /* magic + count, before the CRC entries */

static uint32_t block_crcs[DISK_DATA_BLOCKS];
/* One bit per 4 KiB CRC-table page. A data-block update dirties only the page
 * containing that block's CRC instead of wearing all four metadata sectors. */
static uint8_t crc_dirty_pages = 0;
static bool crc_valid = false;   /* block_crcs[] reflects the on-flash blocks */

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    while (len--) {
        crc ^= *data++;
        for (unsigned bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(crc & 1));
    }
    return crc;
}

static uint32_t crc32_block(const uint8_t data[DISK_BLOCK_SIZE]) {
    return crc32_update(0xffffffffu, data, DISK_BLOCK_SIZE) ^ 0xffffffffu;
}

/* Read a raw (clear-text) flash block without XTS. */
static void read_raw_block(uint32_t idx, uint8_t out[DISK_BLOCK_SIZE]) {
    memcpy(out, (const void *)(XIP_BASE + DISK_FLASH_START + idx * DISK_BLOCK_SIZE),
           DISK_BLOCK_SIZE);
}

/* Write a raw (clear-text) flash block without XTS. */
static bool write_raw_block(uint32_t idx, const uint8_t data[DISK_BLOCK_SIZE]) {
    uint32_t offset = DISK_FLASH_START + idx * DISK_BLOCK_SIZE;
    uint32_t ints = save_and_disable_interrupts();
    flash_range_erase(offset, DISK_BLOCK_SIZE);
    flash_range_program(offset, data, DISK_BLOCK_SIZE);
    restore_interrupts(ints);
    return memcmp((const void *)(XIP_BASE + offset), data, DISK_BLOCK_SIZE) == 0;
}

/* Persist the in-RAM CRC table to the reserved flash blocks. */
static bool crc_table_write(void) {
    for (uint32_t tb = 0; tb < CRC_TABLE_BLOCKS; tb++) {
        if ((crc_dirty_pages & (uint8_t)(1u << tb)) == 0) continue;
        uint8_t buf[DISK_BLOCK_SIZE];
        memset(buf, 0xff, sizeof(buf));
        for (uint32_t i = 0; i < DISK_DATA_BLOCKS; i++) {
            uint32_t g = CRC_HEADER_SIZE + i * 4;
            if (g / DISK_BLOCK_SIZE == tb)
                memcpy(buf + (g % DISK_BLOCK_SIZE), &block_crcs[i], 4);
        }
        if (tb == 0) {
            uint32_t magic = CRC_MAGIC, count = DISK_DATA_BLOCKS;
            memcpy(buf, &magic, 4);
            memcpy(buf + 4, &count, 4);
        }
        if (!write_raw_block(DISK_TABLE_START_BLOCK + tb, buf)) return false;
        crc_dirty_pages &= (uint8_t)~(1u << tb);
    }
    return true;
}

/* Load the CRC table from flash. Returns true if a valid table was found. */
static bool crc_table_load(void) {
    uint8_t buf[DISK_BLOCK_SIZE];
    uint32_t cur_tb = 0;
    read_raw_block(DISK_TABLE_START_BLOCK, buf);
    uint32_t magic, count;
    memcpy(&magic, buf, 4);
    memcpy(&count, buf + 4, 4);
    if (magic != CRC_MAGIC || count != DISK_DATA_BLOCKS) {
        crc_valid = false;
        return false;
    }
    for (uint32_t i = 0; i < DISK_DATA_BLOCKS; i++) {
        uint32_t g = CRC_HEADER_SIZE + i * 4;
        uint32_t tb = g / DISK_BLOCK_SIZE;
        if (tb != cur_tb) {
            read_raw_block(DISK_TABLE_START_BLOCK + tb, buf);
            cur_tb = tb;
        }
        memcpy(&block_crcs[i], buf + (g % DISK_BLOCK_SIZE), 4);
    }
    crc_dirty_pages = 0;
    crc_valid = true;
    return true;
}

/* ------------------------------------------------------------------ */
/* Deferred write-behind queue.                                       */
/*                                                                     */
/* USB MSC callbacks only queue sector writes and never touch flash    */
/* directly. fj_msc_task() (main loop) performs the actual flash       */
/* erase/program, so long interrupt-disabled operations never happen   */
/* inside a USB transaction.                                           */
/* ------------------------------------------------------------------ */
#define WRITE_QUEUE_SIZE 64

typedef struct {
    uint32_t lba;
    uint8_t data[DISK_SECTOR_SIZE];
    bool in_use;
} pending_write_t;

static pending_write_t wq[WRITE_QUEUE_SIZE];

static bool wq_enqueue(uint32_t lba, const uint8_t data[DISK_SECTOR_SIZE]) {
    for (unsigned i = 0; i < WRITE_QUEUE_SIZE; i++) {
        if (!wq[i].in_use) {
            wq[i].lba = lba;
            memcpy(wq[i].data, data, DISK_SECTOR_SIZE);
            wq[i].in_use = true;
            return true;
        }
    }
    return false; /* queue full */
}

static bool wq_empty(void) {
    for (unsigned i = 0; i < WRITE_QUEUE_SIZE; i++) {
        if (wq[i].in_use) return false;
    }
    return true;
}

static void wq_reset(void) {
    fj_secure_zero(wq, sizeof(wq));
}

/* Apply any pending writes that belong to flash block 'idx' onto the
 * decrypted block 'clear' (8 sectors in clear text). Returns true if any
 * pending write was applied (the on-flash CRC for this block is then stale). */
static bool wq_apply_to_block(uint32_t idx, uint8_t clear[DISK_BLOCK_SIZE]) {
    bool applied = false;
    for (unsigned i = 0; i < WRITE_QUEUE_SIZE; i++) {
        if (!wq[i].in_use) continue;
        if (block_index_for_lba(wq[i].lba) != idx) continue;
        uint32_t off = (wq[i].lba % DISK_SECTORS_PER_BLOCK) * DISK_SECTOR_SIZE;
        memcpy(clear + off, wq[i].data, DISK_SECTOR_SIZE);
        applied = true;
    }
    return applied;
}

/* Read flash block 'idx' from XIP, decrypt all 8 sectors and apply any
 * pending writes for that block. Result is 4 KiB of clear text. */
static bool read_block_apply(uint32_t idx, uint8_t clear[DISK_BLOCK_SIZE]) {
    if (idx >= DISK_DATA_BLOCKS) return false;
    const uint8_t *raw = (const uint8_t *)(XIP_BASE + DISK_FLASH_START +
                                           idx * DISK_BLOCK_SIZE);
    for (uint32_t s = 0; s < DISK_SECTORS_PER_BLOCK; s++) {
        uint32_t lba = idx * DISK_SECTORS_PER_BLOCK + s;
        uint8_t tweak[16];
        make_tweak(lba, tweak);
        memcpy(clear + s * DISK_SECTOR_SIZE, raw + s * DISK_SECTOR_SIZE,
               DISK_SECTOR_SIZE);
        if (!fj_xts_sector(disk_key, tweak, clear + s * DISK_SECTOR_SIZE, false))
            return false;
    }
    /* FJ-003: when a CRC table is loaded, verify this block's CRC against the
     * on-flash (decrypted) data BEFORE applying any queued writes, so
     * pre-existing corruption is never legitimized into a new CRC. (CRC-32 is
     * corruption detection, not cryptographic tamper protection.) The writes
     * are applied only after the existing block verifies. */
    if (crc_valid && crc32_block(clear) != block_crcs[idx]) {
        return false;
    }
    wq_apply_to_block(idx, clear);
    return true;
}

/* Encrypt and write one 4 KiB block from clear text, updating its CRC. */
static bool write_block(uint32_t idx, const uint8_t clear[DISK_BLOCK_SIZE]) {
    if (idx >= DISK_DATA_BLOCKS) return false;
    uint8_t enc[DISK_BLOCK_SIZE];
    for (uint32_t s = 0; s < DISK_SECTORS_PER_BLOCK; s++) {
        uint32_t lba = idx * DISK_SECTORS_PER_BLOCK + s;
        uint8_t tweak[16];
        make_tweak(lba, tweak);
        memcpy(enc + s * DISK_SECTOR_SIZE, clear + s * DISK_SECTOR_SIZE,
               DISK_SECTOR_SIZE);
        if (!fj_xts_sector(disk_key, tweak, enc + s * DISK_SECTOR_SIZE, true)) {
            return false; /* failed to encrypt; leave on-flash copy intact */
        }
    }
    if (!write_raw_block(idx, enc)) return false;
    block_crcs[idx] = crc32_block(clear);
    uint32_t crc_byte = CRC_HEADER_SIZE + idx * sizeof(block_crcs[0]);
    crc_dirty_pages |= (uint8_t)(1u << (crc_byte / DISK_BLOCK_SIZE));
    return true;
}

/* Write all pending sectors to flash. Each touched 4 KiB block is written
 * once (reads current on-flash block, applies pending writes, encrypts),
 * then the CRC table is persisted if any block changed. */
static bool flush_pending_writes(void) {
    if (wq_empty() && crc_dirty_pages == 0) return true;
    for (unsigned i = 0; i < WRITE_QUEUE_SIZE; i++) {
        if (!wq[i].in_use) continue;
        uint32_t idx = block_index_for_lba(wq[i].lba);
        uint8_t clear[DISK_BLOCK_SIZE];
        if (!read_block_apply(idx, clear) || !write_block(idx, clear)) {
            disk_io_error = true;
            return false; /* retain the writes; never acknowledge a later write */
        }
        /* Drop every queued write belonging to this block. */
        for (unsigned j = 0; j < WRITE_QUEUE_SIZE; j++) {
            if (wq[j].in_use && block_index_for_lba(wq[j].lba) == idx)
                wq[j].in_use = false;
        }
    }
    if (crc_dirty_pages && !crc_table_write()) {
        disk_io_error = true;
        return false;
    }
    disk_io_error = false;
    return true;
}

/* --- FAT16 image generation ------------------------------------------ */

/* Build the clear-text content of disk sector 'lba' (0 <= lba < total). */
static void build_clear_sector(uint32_t lba, uint8_t out[DISK_SECTOR_SIZE]) {
    memset(out, 0, DISK_SECTOR_SIZE);

    if (lba == 0) {
        /* Boot sector. */
        out[0] = 0xEB; out[1] = 0x3C; out[2] = 0x90;
        memcpy(out + 3, "FJAEGER ", 8);
        out[11] = 0x00; out[12] = 0x02;              /* bytes/sector = 512 */
        out[13] = 1;                                 /* sectors/cluster = 1 */
        out[14] = 1;                                 /* reserved = 1 */
        out[16] = 2;                                 /* number of FATs */
        out[17] = 0x00; out[18] = 0x02;              /* root entries = 512 */
        out[19] = 0x00; out[20] = 0x00;              /* 16-bit total = 0 */
        out[21] = 0xF8;                              /* media */
        out[22] = (uint8_t)(fat_sectors & 0xff);
        out[23] = (uint8_t)(fat_sectors >> 8);       /* FAT size (16-bit) */
        out[24] = 0x00; out[25] = 0x00;              /* sect/track */
        out[26] = 0x00; out[27] = 0x00;              /* heads */
        out[28] = 0x00; out[29] = 0x00; out[30] = 0x00; out[31] = 0x00; /* hidden */
        out[32] = (uint8_t)(DISK_TOTAL_SECTORS & 0xff);
        out[33] = (uint8_t)((DISK_TOTAL_SECTORS >> 8) & 0xff);
        out[34] = (uint8_t)((DISK_TOTAL_SECTORS >> 16) & 0xff);
        out[35] = (uint8_t)((DISK_TOTAL_SECTORS >> 24) & 0xff); /* 32-bit total */
        out[36] = 0x80;                              /* drive number */
        out[37] = 0x00;                              /* reserved */
        out[38] = 0x29;                              /* boot signature */
        out[39] = 0x12; out[40] = 0x34; out[41] = 0x56; out[42] = 0x78; /* serial */
        memcpy(out + 43, "FJAEGER DISK ", 12);       /* volume label */
        memcpy(out + 54, "FAT16   ", 8);             /* FAT type */
        out[510] = 0x55; out[511] = 0xAA;
    } else if (lba >= 1 && lba < 1u + 2u * fat_sectors) {
        /* FAT region: entries. */
        uint32_t fat_lba = (lba - 1) % fat_sectors;
        uint32_t base_entry = (fat_lba * DISK_SECTOR_SIZE) / 2;
        if (base_entry == 0) {
            out[0] = 0xF8; out[1] = 0xFF;            /* FAT[0] media */
            out[2] = 0xFF; out[3] = 0xFF;            /* FAT[1] EOC */
        }
    } else if (lba == root_dir_lba) {
        /* Root directory: first entry is the volume label (attribute 0x08).
         * udev/gvfs and Nautilus read the volume label from here (not from
         * the boot-sector label field), so a missing label entry makes the
         * volume appear unlabelled. */
        memset(out, ' ', 11);                        /* name(8) + ext(3) */
        memcpy(out, "FJAEGER", 7);
        out[11] = 0x08;                              /* ATTR_VOLUME_ID */
    }
    /* remaining root directory entries (root_dir_lba+1 .. data_lba-1) and
     * the data region are all zero. */
}

/* Rewrite and verify every block, including unused file data. Write the
 * boot sector last and publish CRCs only from the intended plaintext. */
static void format_begin(uint32_t *remaining) {
    disk_ready = disk_unlocked = fs_initialised = false;
    wq_reset();
    crc_valid = false;
    crc_dirty_pages = (uint8_t)((1u << CRC_TABLE_BLOCKS) - 1u);
    *remaining = DISK_DATA_BLOCKS;
}

/* Process one block per main-loop tick so USB and auto-lock stay live.
 * No host I/O is accepted until the complete table has been verified. */
static bool format_step(uint32_t *remaining) {
    uint32_t idx = --*remaining;
    uint8_t clear[DISK_BLOCK_SIZE];
    for (uint32_t s = 0; s < DISK_SECTORS_PER_BLOCK; s++)
        build_clear_sector(idx * DISK_SECTORS_PER_BLOCK + s, clear + s * DISK_SECTOR_SIZE);
    if (!write_block(idx, clear) || (!idx && !crc_table_write())) {
        fj_msc_force_lock();
        return false;
    }
    if (!idx) {
        crc_valid = fs_initialised = disk_unlocked = disk_ready = true;
        disk_io_error = false;
    }
    return true;
}

/* Compute FAT16 geometry for the fixed partition size. */
static void compute_geometry(void) {
    /* Start with a guess and iterate to convergence. */
    uint32_t reserved = 1;
    uint32_t root_sectors = 32; /* 512 entries */
    uint32_t fats = 2;
    uint32_t fat_sz = 1;
    for (int iter = 0; iter < 16; iter++) {
        uint32_t data = DISK_TOTAL_SECTORS - reserved - fats * fat_sz - root_sectors;
        uint32_t clusters = data; /* spc = 1 */
        uint32_t needed = (clusters + 2) * 2;
        uint32_t new_fat = (needed + DISK_SECTOR_SIZE - 1) / DISK_SECTOR_SIZE;
        if (new_fat == fat_sz) break;
        fat_sz = new_fat;
    }
    fat_sectors = (uint16_t)fat_sz;
    root_dir_lba = reserved + fats * fat_sectors;
    data_lba = root_dir_lba + 32;
    total_clusters = DISK_TOTAL_SECTORS - data_lba;
}

/* Decrypt the boot sector, check its 0x55 0xAA signature AND its CRC from
 * the persistent integrity table. */
static bool boot_sector_valid(void) {
    uint8_t clear[DISK_BLOCK_SIZE];
    if (!read_block_apply(0, clear)) return false;
    if (!(clear[510] == 0x55 && clear[511] == 0xAA)) return false;
    return crc32_block(clear) == block_crcs[0];
}

/* ------------------------------------------------------------------ */
/* Backup file: minimal FAT16 file operations for "FJAEGER.BAK".       */
/* ------------------------------------------------------------------ */
#define BACKUP_NAME        "FJAEGER"      /* 8.3 name (padded to 8) */
#define BACKUP_EXT         "BAK"
#define BACKUP_ATTR        0x20           /* archive */
#define FAT_EOC            0xFFFF
#define FAT_FREE           0x0000
#define ROOT_ENTRY_SIZE    32
#define ROOT_ENTRIES       (32 * DISK_SECTOR_SIZE / ROOT_ENTRY_SIZE) /* 512 */

static bool read_sector_raw(uint32_t lba, uint8_t out[DISK_SECTOR_SIZE]) {
    uint8_t clear[DISK_BLOCK_SIZE];
    if (lba >= DISK_TOTAL_SECTORS || !read_block_apply(block_index_for_lba(lba), clear)) return false;
    memcpy(out, clear + (lba % DISK_SECTORS_PER_BLOCK) * DISK_SECTOR_SIZE,
           DISK_SECTOR_SIZE);
    return true;
}

/* Read-modify-write one clear-text sector via the block layer. */
static bool write_sector_raw(uint32_t lba, const uint8_t in[DISK_SECTOR_SIZE]) {
    uint8_t clear[DISK_BLOCK_SIZE];
    if (lba >= DISK_TOTAL_SECTORS || !read_block_apply(block_index_for_lba(lba), clear)) return false;
    memcpy(clear + (lba % DISK_SECTORS_PER_BLOCK) * DISK_SECTOR_SIZE,
           in, DISK_SECTOR_SIZE);
    return write_block(block_index_for_lba(lba), clear);
}

/* FAT 1 begins at reserved sector (LBA 1). Entry 'e' is at byte 2*e. */
static uint32_t fat1_lba(uint32_t byte_off) {
    return 1u + byte_off / DISK_SECTOR_SIZE;
}

static bool fat_read_entry(uint32_t e, uint16_t *val) {
    uint8_t sec[DISK_SECTOR_SIZE];
    if (e < 2 || e > total_clusters + 1 || !read_sector_raw(fat1_lba(e * 2), sec)) return false;
    uint32_t off = (e * 2) % DISK_SECTOR_SIZE;
    *val = (uint16_t)(sec[off] | ((uint16_t)sec[off + 1] << 8));
    return true;
}

/* Write 'val' to FAT entry 'e' in both FAT copies (mirrored). */
static bool fat_write_entry(uint32_t e, uint16_t val) {
    if (e < 2 || e > total_clusters + 1) return false;
    uint32_t off = (e * 2) % DISK_SECTOR_SIZE;
    for (unsigned copy = 0; copy < 2; copy++) {
        uint32_t lba = fat1_lba(e * 2) + copy * fat_sectors;
        uint8_t sec[DISK_SECTOR_SIZE];
        if (!read_sector_raw(lba, sec)) return false;
        sec[off] = (uint8_t)val;
        sec[off + 1] = (uint8_t)(val >> 8);
        if (!write_sector_raw(lba, sec)) return false;
    }
    return true;
}

/* Cluster number -> data LBA (FAT16: cluster 2 starts the data region). */
static uint32_t cluster_lba(uint32_t cluster) {
    return data_lba + (cluster - 2);
}

/* Find a contiguous run of 'n' free clusters starting at or after 'start'.
 * Returns the first cluster, or 0 if none. */
static uint32_t find_free_run(uint32_t n, uint32_t start) {
    uint32_t run = 0;
    uint32_t first = 0;
    for (uint32_t c = start; c <= total_clusters + 1; c++) {
        uint16_t v;
        if (!fat_read_entry(c, &v)) return 0;
        if (v == FAT_FREE) {
            if (run == 0) first = c;
            run++;
            if (run >= n) return first;
        } else {
            run = 0;
        }
    }
    return 0;
}

/* Locate the root-directory entry named FJAEGER.BAK. Returns its byte offset
 * into the root directory, -1 if absent, or -2 on read error. */
static int find_backup_root_entry(void) {
    uint8_t name[8], ext[3];
    memset(name, ' ', 8);
    memcpy(name, BACKUP_NAME, strlen(BACKUP_NAME));
    memset(ext, ' ', 3);
    memcpy(ext, BACKUP_EXT, strlen(BACKUP_EXT));

    for (uint32_t r = 0; r < ROOT_ENTRIES; r++) {
        uint32_t byte_off = r * ROOT_ENTRY_SIZE;
        uint32_t lba = root_dir_lba + byte_off / DISK_SECTOR_SIZE;
        uint8_t sec[DISK_SECTOR_SIZE];
        if (!read_sector_raw(lba, sec)) return -2;
        const uint8_t *e = sec + (byte_off % DISK_SECTOR_SIZE);
        if (e[0] == 0x00) return -1;        /* end of directory */
        if (e[0] == 0xE5) continue;         /* free entry */
        if ((e[11] & 0x08) != 0) continue;  /* skip volume label */
        if (memcmp(e, name, 8) == 0 && memcmp(e + 8, ext, 3) == 0)
            return (int)byte_off;
    }
    return -1;
}

static bool write_root_entry(uint32_t byte_off, const uint8_t entry[ROOT_ENTRY_SIZE]) {
    uint32_t lba = root_dir_lba + byte_off / DISK_SECTOR_SIZE;
    uint8_t sec[DISK_SECTOR_SIZE];
    if (!read_sector_raw(lba, sec)) return false;
    memcpy(sec + (byte_off % DISK_SECTOR_SIZE), entry, ROOT_ENTRY_SIZE);
    return write_sector_raw(lba, sec);
}

bool fj_msc_backup_exists(void) {
    if (!disk_ready || !fs_initialised) return false;
    return find_backup_root_entry() >= 0;
}

bool fj_msc_backup_write(const uint8_t *data, size_t len) {
    if (!disk_ready || !fs_initialised) return false;
    if (!data || len == 0 || len > FJ_MSC_BACKUP_MAX) return false;
    if (!fj_msc_backup_delete()) return false;
    int slot = -1;
    for (uint32_t bo = 0; bo < ROOT_ENTRIES * ROOT_ENTRY_SIZE; bo += ROOT_ENTRY_SIZE) {
        uint8_t sec[DISK_SECTOR_SIZE];
        if (!read_sector_raw(root_dir_lba + bo / DISK_SECTOR_SIZE, sec)) return false;
        uint8_t first = sec[bo % DISK_SECTOR_SIZE];
        if (first == 0x00 || first == 0xe5) { slot = (int)bo; break; }
    }
    if (slot < 0) return false;   /* directory full */

    uint32_t clusters = (uint32_t)((len + DISK_SECTOR_SIZE - 1) / DISK_SECTOR_SIZE);
    uint32_t first = find_free_run(clusters, 2);
    if (first == 0) return false;

    uint8_t name[8], ext[3];
    memset(name, ' ', 8);
    memcpy(name, BACKUP_NAME, strlen(BACKUP_NAME));
    memset(ext, ' ', 3);
    memcpy(ext, BACKUP_EXT, strlen(BACKUP_EXT));

    /* Write data clusters. */
    size_t pos = 0;
    uint32_t c = first;
    for (uint32_t i = 0; i < clusters; i++, c++) {
        uint8_t sec[DISK_SECTOR_SIZE];
        memset(sec, 0, sizeof(sec));
        size_t n = len - pos;
        if (n > DISK_SECTOR_SIZE) n = DISK_SECTOR_SIZE;
        memcpy(sec, data + pos, n);
        pos += n;
        if (!write_sector_raw(cluster_lba(c), sec)) return false;
    }

    /* Link the chain in the FAT (last cluster -> EOC). */
    for (uint32_t i = 0; i < clusters; i++) {
        uint16_t next = (i + 1 < clusters) ? (uint16_t)(first + i + 1) : FAT_EOC;
        if (!fat_write_entry(first + i, next)) return false;
    }

    /* Root directory entry. */
    uint8_t entry[ROOT_ENTRY_SIZE];
    memset(entry, 0, sizeof(entry));
    memcpy(entry, name, 8);
    memcpy(entry + 8, ext, 3);
    entry[11] = BACKUP_ATTR;
    /* DOS time/date: fixed, not important. */
    entry[20] = 0x00; entry[21] = 0x00;   /* hi start cluster */
    entry[26] = (uint8_t)(first & 0xff);
    entry[27] = (uint8_t)((first >> 8) & 0xff);
    entry[28] = (uint8_t)(len & 0xff);
    entry[29] = (uint8_t)((len >> 8) & 0xff);
    entry[30] = (uint8_t)((len >> 16) & 0xff);
    entry[31] = (uint8_t)((len >> 24) & 0xff);

    return write_root_entry((uint32_t)slot, entry) && flush_pending_writes();
}

#define BACKUP_CLUSTERS ((FJ_MSC_BACKUP_MAX + DISK_SECTOR_SIZE - 1) / DISK_SECTOR_SIZE)
typedef struct {
    uint16_t chain[BACKUP_CLUSTERS];
    uint32_t size, count;
} backup_file_t;

/* Validate the entire chain before reading file data or changing any sector.
 * Exact length and an EOC at the last entry also rule out cycles. */
static bool backup_chain(uint32_t slot, backup_file_t *file) {
    uint8_t sec[DISK_SECTOR_SIZE];
    if (!read_sector_raw(root_dir_lba + slot / DISK_SECTOR_SIZE, sec)) return false;
    const uint8_t *e = sec + slot % DISK_SECTOR_SIZE;
    if (e[11] & 0x18) return false;
    file->size = (uint32_t)e[28] | ((uint32_t)e[29] << 8) |
                 ((uint32_t)e[30] << 16) | ((uint32_t)e[31] << 24);
    if (!file->size || file->size > FJ_MSC_BACKUP_MAX) return false;
    file->count = (file->size + DISK_SECTOR_SIZE - 1) / DISK_SECTOR_SIZE;
    uint16_t c = (uint16_t)(e[26] | (e[27] << 8));
    for (uint32_t i = 0; i < file->count; i++) {
        if (c < 2 || c > total_clusters + 1) return false;
        file->chain[i] = c;
        if (!fat_read_entry(c, &c)) return false;
    }
    return c >= 0xfff8;
}

bool fj_msc_backup_read(uint8_t *out, size_t cap, size_t *len) {
    if (!disk_ready || !fs_initialised || !out || !len || !flush_pending_writes()) return false;
    int slot = find_backup_root_entry();
    backup_file_t file;
    if (slot < 0 || !backup_chain((uint32_t)slot, &file) || cap < file.size) return false;
    size_t pos = 0;
    for (uint32_t i = 0; i < file.count; i++) {
        uint8_t sec[DISK_SECTOR_SIZE];
        if (!read_sector_raw(cluster_lba(file.chain[i]), sec)) return false;
        size_t n = file.size - pos;
        if (n > sizeof(sec)) n = sizeof(sec);
        memcpy(out + pos, sec, n);
        pos += n;
    }
    *len = pos;
    return true;
}

/* Internal cleanup also runs after the USB volume has closed. */
static bool delete_backup(void) {
    if (!flush_pending_writes()) return false;
    int slot = find_backup_root_entry();
    if (slot < 0) return slot == -1;
    backup_file_t file;
    if (!backup_chain((uint32_t)slot, &file)) return false;
    const uint8_t zero[DISK_SECTOR_SIZE] = {0};
    for (uint32_t i = 0; i < file.count; i++)
        if (!write_sector_raw(cluster_lba(file.chain[i]), zero)) return false;
    for (uint32_t i = 0; i < file.count; i++)
        if (!fat_write_entry(file.chain[i], FAT_FREE)) return false;
    const uint8_t removed[ROOT_ENTRY_SIZE] = {0xe5};
    return write_root_entry((uint32_t)slot, removed) && flush_pending_writes();
}

bool fj_msc_backup_delete(void) {
    return disk_ready && fs_initialised && delete_backup();
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */
void fj_msc_init(void) {
    compute_geometry();
    wq_reset();
    disk_ready = false;
    disk_unlocked = false;
    fs_initialised = false;
    disk_io_error = false;
    disk_lock_pending = false;
}

/* Derive the 32-byte disk key-wrapping key from the disk PIN and salt using
 * slow, salted PBKDF2-HMAC-SHA256. The disk key is protected with AES-256-GCM
 * keyed by this value; the GCM tag verifies the PIN and the ciphertext, so no
 * separate verification hash is stored (which would otherwise reveal the disk
 * key as ciphertext XOR hash). */
#define DISK_WRAP_AAD "Fjaeger disk key v1"

/* Mount only a verified filesystem. Recovery requires explicit formatting. */
static bool mount_filesystem(void) {
    if (!crc_table_load() || !boot_sector_valid()) {
        /* Corrupt filesystem. Fail closed and do not auto-format. */
        fs_initialised = false;
        return false;
    }
    fs_initialised = true;
    return true;
}

bool fj_msc_has_pin(void) {
    return fj_keys_disk_secret_set();
}

/* Whether the disk PIN is currently blocked (needs a PUK). */
bool fj_msc_pin_blocked(void) {
    fj_security_t sec;
    return fj_keys_get_security(&sec) && sec.disk_blocked;
}

bool fj_msc_unlock(const char *pin) {
    static fj_disk_job_t djsync;
    fj_disk_job_start(&djsync, FJ_JOB_DISK_UNLOCK, pin);
    while (djsync.busy) fj_disk_job_step(&djsync);
    fj_disk_job_step(&djsync); /* scrub immediate job-start failures too */
    return djsync.result == FJ_RES_OK;
}

/* The disk key is wrapped only by the disk PIN. A PUK can safely clear the
 * brute-force block, but cannot substitute for that PIN without weakening
 * the at-rest encryption model. */
fj_puk_result_t fj_msc_unblock_puk(const char *puk) {
    static fj_disk_job_t djsync;
    fj_disk_job_start(&djsync, FJ_JOB_DISK_UNBLOCK, puk);
    while (djsync.busy) fj_disk_job_step(&djsync);
    fj_disk_job_step(&djsync);
    switch (djsync.result) {
        case FJ_RES_OK:     return FJ_PUK_OK;
        case FJ_RES_NO_PUK: return FJ_PUK_UNSET;
        case FJ_RES_WIPED:  return FJ_PUK_WIPED;
        default:            return FJ_PUK_WRONG;
    }
}

void fj_msc_lock(void) {
    /* Close the USB volume immediately. If flash refuses a queued write,
     * retain the disk key and queue in RAM for a later retry. */
    disk_ready = false;
    if (disk_unlocked && (!flush_pending_writes() ||
        (fs_initialised && !delete_backup()))) {
        disk_lock_pending = true;
        lock_retry_at = get_absolute_time() + 1000000;
        return;
    }
    disk_unlocked = false;
    disk_lock_pending = false;
    disk_io_error = false;
    wq_reset();
    fj_secure_zero(disk_key, sizeof(disk_key));
}

bool fj_msc_lock_pending(void) { return disk_lock_pending; }

void fj_msc_force_lock(void) {
    disk_ready = false;
    disk_unlocked = false;
    disk_lock_pending = false;
    disk_io_error = false;
    wq_reset();
    fj_secure_zero(disk_key, sizeof(disk_key));
}

bool fj_msc_set_pin(const char *pin) {
    static fj_disk_job_t djsync;
    fj_disk_job_start(&djsync, FJ_JOB_DISK_SETPIN, pin);
    while (djsync.busy) fj_disk_job_step(&djsync);
    fj_disk_job_step(&djsync);
    return djsync.result == FJ_RES_OK;
}

bool fj_msc_format(void) {
    /* FJ-007: explicit reformat. The disk key must already be unwrapped; a
     * corrupt store is never auto-formatted, the user must act. */
    if (!disk_unlocked || disk_lock_pending || fj_state_get() != FJ_STATE_UNLOCKED) return false;
    uint32_t remaining;
    format_begin(&remaining);
    while (remaining)
        if (!format_step(&remaining)) return false;
    return true;
}

void fj_msc_task(void) {
    if (disk_lock_pending) {
        if (absolute_time_diff_us(lock_retry_at, get_absolute_time()) >= 0)
            fj_msc_lock();
    } else if (disk_ready && !disk_io_error) {
        (void)flush_pending_writes();
    }
}

void tud_msc_inquiry_cb(uint8_t lun, uint8_t vendor_id[8],
                        uint8_t product_id[16], uint8_t product_rev[4]) {
    (void)lun;
    const char vid[] = "Fjaeger";
    const char pid[] = "Encrypted Drive";
    const char rev[] = "1.0";
    memcpy(vendor_id, vid, strlen(vid));
    memcpy(product_id, pid, strlen(pid));
    memcpy(product_rev, rev, strlen(rev));
}

bool tud_msc_test_unit_ready_cb(uint8_t lun) {
    (void)lun;
    if (!disk_ready || !fs_initialised) {
        /* Report "media not present" until the drive is explicitly unlocked. */
        tud_msc_set_sense(lun, SCSI_SENSE_NOT_READY, 0x3a, 0x00);
        return false;
    }
    return true;
}

void tud_msc_capacity_cb(uint8_t lun, uint32_t *block_count, uint16_t *block_size) {
    (void)lun;
    *block_count = DISK_TOTAL_SECTORS;
    *block_size  = DISK_SECTOR_SIZE;
}

bool tud_msc_start_stop_cb(uint8_t lun, uint8_t power_condition,
                           bool start, bool load_eject) {
    (void)lun;
    (void)power_condition;
    if (load_eject && !start) {
        /* Defer the eject until the main loop has persisted queued writes.
         * Flash operations must never run inside a USB callback. */
        if (!wq_empty() || crc_dirty_pages != 0 || disk_io_error) return false;
        fj_msc_set_ready(false);
    } else {
        if (!start && (!wq_empty() || crc_dirty_pages != 0 || disk_io_error))
            return false;
        fj_msc_set_ready(start);
    }
    return true;
}

int32_t tud_msc_read10_cb(uint8_t lun, uint32_t lba, uint32_t offset,
                          void *buffer, uint32_t bufsize) {
    (void)lun;
    if (!disk_ready || disk_io_error) return -1;
    if (lba >= DISK_TOTAL_SECTORS || offset > DISK_SECTOR_SIZE ||
        bufsize > DISK_SECTOR_SIZE - offset) return -1;

    fj_led_activity();
    uint8_t clear[DISK_BLOCK_SIZE];
    if (!read_block_apply(block_index_for_lba(lba), clear)) return -1;
    uint32_t off = (lba % DISK_SECTORS_PER_BLOCK) * DISK_SECTOR_SIZE;
    memcpy(buffer, clear + off + offset, bufsize);
    return (int32_t)bufsize;
}

bool tud_msc_is_writable_cb(uint8_t lun) {
    (void)lun;
    /* Writes only allowed while the drive is unlocked. */
    return disk_ready && !disk_io_error;
}

int32_t tud_msc_write10_cb(uint8_t lun, uint32_t lba, uint32_t offset,
                           uint8_t *buffer, uint32_t bufsize) {
    (void)lun;
    if (!disk_ready || disk_io_error) return -1;
    if (lba >= DISK_TOTAL_SECTORS || offset > DISK_SECTOR_SIZE ||
        bufsize > DISK_SECTOR_SIZE - offset) return -1;

    fj_led_activity();
    uint8_t sector[DISK_SECTOR_SIZE];
    if (offset == 0 && bufsize == DISK_SECTOR_SIZE) {
        /* Full-sector write: enqueue directly. */
        memcpy(sector, buffer, DISK_SECTOR_SIZE);
    } else {
        /* Partial write: read the existing sector, patch, enqueue full sector. */
        uint8_t clear[DISK_BLOCK_SIZE];
        if (!read_block_apply(block_index_for_lba(lba), clear)) return -1;
        uint32_t off = (lba % DISK_SECTORS_PER_BLOCK) * DISK_SECTOR_SIZE;
        memcpy(sector, clear + off, DISK_SECTOR_SIZE);
        memcpy(sector + offset, buffer, bufsize);
    }

    if (!wq_enqueue(lba, sector)) {
        /* Never erase/program flash from inside the USB callback. The host
         * receives a failed write and may retry after the main loop flushes. */
        return -1;
    }
    return (int32_t)bufsize;
}

int32_t tud_msc_scsi_cb(uint8_t lun, uint8_t const scsi_cmd[16],
                        void *buffer, uint16_t bufsize) {
    (void)lun;
    (void)scsi_cmd;
    (void)buffer;
    (void)bufsize;
    return 0;
}

/* Set ready only when the drive has been unlocked with its PIN. */
void fj_msc_set_ready(bool ready) {
    /* Caller must defer unmount while writes are pending. */
    if (!ready && (!wq_empty() || crc_dirty_pages != 0 || disk_io_error)) return;
    disk_ready = ready && disk_unlocked && fs_initialised &&
                 !disk_lock_pending && fj_state_get() == FJ_STATE_UNLOCKED;
}

bool fj_msc_is_ready(void) {
    return disk_ready && disk_unlocked && fs_initialised;
}

#endif /* CFG_TUD_MSC */

/* ------------------------------------------------------------------ */
/* Cooperative disk-layer jobs                                        */
/* ------------------------------------------------------------------ */
static bool dkdf_begin(fj_disk_job_t *j, unsigned slot, const char *pin,
                       const uint8_t salt[16]) {
    return fj_kdf_begin(&j->kdf[slot], (const uint8_t *)pin, strlen(pin),
                        salt, 16, FJ_PBKDF2_ITERATIONS);
}

static bool dkdf_chunk_done(fj_kdf_t *k) {
    unsigned n = 0;
    while (k->running && n++ < FJ_JOB_KDF_CHUNK) fj_kdf_step(k);
    return !k->running && !k->failed;
}

void fj_disk_job_start(fj_disk_job_t *j, fj_job_kind_t kind, const char *a1) {
    fj_secure_zero(j, sizeof(*j));
    j->kind = kind;
    j->result = FJ_RES_ERR;
    j->busy = true;
    if (a1 && strlen(a1) >= sizeof(j->a1)) {
        j->result = FJ_RES_BAD_SECRET; j->busy = false; return;
    }
    if (a1) { strncpy(j->a1, a1, sizeof(j->a1) - 1); j->a1[sizeof(j->a1) - 1] = '\0'; }
    if (fj_state_get() != FJ_STATE_UNLOCKED || disk_lock_pending) {
        j->result = FJ_RES_BAD_SECRET;
        j->busy = false;
        return;
    }

    switch (kind) {
    case FJ_JOB_DISK_FORMAT:
        if (!a1 && disk_unlocked) {
            format_begin(&j->format_remaining);
            return;
        }
        /* An unmounted disk needs a fresh PIN verification. */
        /* fall through */
    case FJ_JOB_DISK_UNLOCK: {
        if (!fj_keys_disk_secret_set()) { j->result = FJ_RES_BAD_PIN; j->busy = false; return; }
        fj_security_t sec;
        if (!fj_keys_get_security(&sec)) { j->result = FJ_RES_ERR; j->busy = false; return; }
        if (sec.disk_blocked) { j->result = FJ_RES_BLOCKED; j->busy = false; return; }
        if (!fj_state_brute_ok(FJ_BRUTE_DISK)) { j->result = FJ_RES_BAD_PIN; j->busy = false; return; }
        fj_keys_get_disk_secret(j->enc, j->salt[0], j->nonce, j->tag);
        if (!dkdf_begin(j, 0, j->a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 0;
        return;
    }
    case FJ_JOB_DISK_SETPIN: {
        size_t n = strlen(j->a1);
        if (n < 4 || n > 32) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
        j->first_time = !fj_keys_disk_secret_set();
        if (!j->first_time && !disk_unlocked) { j->result = FJ_RES_BAD_SECRET; j->busy = false; return; }
        fj_random(j->salt[0], 16);
        if (!dkdf_begin(j, 0, j->a1, j->salt[0])) { j->result = FJ_RES_ERR; j->busy = false; return; }
        j->phase = 0;
        return;
    }
    case FJ_JOB_DISK_UNBLOCK:
        j->phase = 0;
        fj_state_job_start(&j->puk, FJ_JOB_VERIFY_PUK, j->a1, NULL, NULL);
        return;
    default:
        j->result = FJ_RES_ERR;
        j->busy = false;
        return;
    }
}

/* Retain only the completion status; all PIN/KDF/wrapping state is secret. */
static void disk_job_scrub(fj_disk_job_t *j) {
    if (j->first_time && j->result != FJ_RES_OK && !disk_unlocked)
        fj_secure_zero(disk_key, sizeof(disk_key));
    fj_job_kind_t kind = j->kind;
    fj_job_result_t result = j->result;
    fj_secure_zero(j, sizeof(*j));
    j->kind = kind;
    j->result = result;
}

void fj_disk_job_cancel(fj_disk_job_t *j) {
    if (j->format_remaining) fj_msc_force_lock();
    j->result = FJ_RES_ERR;
    disk_job_scrub(j);
}

bool fj_disk_job_step(fj_disk_job_t *j) {
    if (!j->busy) {
        disk_job_scrub(j);
        return false;
    }
    if (fj_state_get() != FJ_STATE_UNLOCKED) {
        if (j->format_remaining) fj_msc_force_lock();
        j->result = FJ_RES_BAD_SECRET;
        j->busy = false;
        disk_job_scrub(j);
        return false;
    }
    if (j->format_remaining) {
        bool ok = format_step(&j->format_remaining);
        if (ok && j->format_remaining) return true;
        j->result = ok ? FJ_RES_OK : FJ_RES_DRIVE;
        disk_job_scrub(j);
        return false;
    }
    switch (j->kind) {
    case FJ_JOB_DISK_FORMAT:
    case FJ_JOB_DISK_UNLOCK:
        if (j->phase == 0) {
            if (!dkdf_chunk_done(&j->kdf[0])) break;
            uint8_t key[32];
            if (!fj_aes_gcm_decrypt_with_aad(j->kdf[0].out, j->nonce, j->tag,
                    (const uint8_t *)DISK_WRAP_AAD, sizeof(DISK_WRAP_AAD) - 1,
                    j->enc, sizeof(j->enc), key)) {
                fj_security_t sec;
                if (fj_keys_get_security(&sec)) {
                    sec.disk_fail++;
                    if (sec.disk_fail >= FJ_MAX_PIN_FAILS) sec.disk_blocked = 1;
                    fj_keys_set_security(&sec);
                }
                fj_state_brute_failure(FJ_BRUTE_DISK);
                fj_secure_zero(key, sizeof(key));
                j->result = FJ_RES_BAD_PIN;
                j->busy = false;
                break;
            }
            fj_security_t sec;
            if (fj_keys_get_security(&sec)) {
                if (sec.disk_fail != 0 || sec.disk_blocked) {
                    sec.disk_fail = 0; sec.disk_blocked = 0;
                    fj_keys_set_security(&sec);
                }
            }
            fj_state_brute_success(FJ_BRUTE_DISK);
            memcpy(disk_key, key, sizeof(disk_key));
            fj_secure_zero(key, sizeof(key));
            if (j->kind == FJ_JOB_DISK_FORMAT) {
                format_begin(&j->format_remaining);
                break;
            }
            if (disk_unlocked && !flush_pending_writes()) {
                j->result = FJ_RES_DRIVE; j->busy = false; break;
            }
            if (!mount_filesystem()) {
                fj_msc_force_lock();
                j->result = FJ_RES_DRIVE; j->busy = false; break;
            }
            disk_unlocked = true;
            disk_ready = true;
            j->result = FJ_RES_OK;
            j->busy = false;
        }
        break;
    case FJ_JOB_DISK_SETPIN:
        if (j->phase == 0) {
            if (!dkdf_chunk_done(&j->kdf[0])) break;
            if (j->first_time) fj_random(disk_key, sizeof(disk_key));
            uint8_t enc[32], wrap[32], tag[16];
            memcpy(wrap, j->kdf[0].out, sizeof(wrap));
            fj_random(j->nonce, 12);
            bool ok = fj_aes_gcm_encrypt_with_aad(wrap, j->nonce,
                        (const uint8_t *)DISK_WRAP_AAD, sizeof(DISK_WRAP_AAD) - 1,
                        disk_key, sizeof(disk_key), enc, tag);
            fj_secure_zero(wrap, sizeof(wrap));
            if (!ok) { j->result = FJ_RES_ERR; j->busy = false; break; }
            if (!fj_keys_set_disk_secret(enc, j->salt[0], j->nonce, tag)) { j->result = FJ_RES_ERR; j->busy = false; break; }
            if (j->first_time) {
                format_begin(&j->format_remaining);
                break;
            }
            disk_unlocked = true;
            disk_ready = true;
            j->result = FJ_RES_OK;
            j->busy = false;
        }
        break;
    case FJ_JOB_DISK_UNBLOCK:
        if (j->phase == 0) {
            if (!fj_state_job_step(&j->puk)) {
                if (j->puk.result != FJ_RES_OK) {
                    j->result = j->puk.result;
                    j->busy = false;
                    break;
                }
                fj_security_t sec;
                if (!fj_keys_get_security(&sec)) { j->result = FJ_RES_ERR; j->busy = false; break; }
                sec.disk_fail = 0;
                sec.disk_blocked = 0;
                j->result = fj_keys_set_security(&sec) ? FJ_RES_OK : FJ_RES_ERR;
                j->busy = false;
            }
        }
        break;
    default:
        j->result = FJ_RES_ERR;
        j->busy = false;
        break;
    }
    for (unsigned i = 0; i < sizeof(j->kdf) / sizeof(j->kdf[0]); i++) {
        if (j->kdf[i].failed) {
            j->result = FJ_RES_ERR;
            j->busy = false;
        }
    }
    if (!j->busy) {
        disk_job_scrub(j);
        return false;
    }
    return true;
}
