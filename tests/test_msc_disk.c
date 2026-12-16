#include <assert.h>
#include <stdio.h>
#include <string.h>
#define PICO_FLASH_SIZE_BYTES (16u * 1024u * 1024u)
#define DISK_FLASH_START 0x100000u
#include "../src/usb/msc_disk.c"

uint8_t test_flash[PICO_FLASH_SIZE_BYTES];
static bool fail_crypto, fail_program;
static absolute_time_t now;
absolute_time_t get_absolute_time(void) { return now; }
int64_t absolute_time_diff_us(absolute_time_t a, absolute_time_t b) { return b-a; }
void fj_led_activity(void) {}
fj_state_t fj_state_get(void) { return FJ_STATE_UNLOCKED; }
void flash_range_erase(uint32_t off, size_t len) {
    assert(off >= DISK_FLASH_START && off + len <= DISK_FLASH_START + DISK_FLASH_SIZE);
    memset(test_flash + off, 0xff, len);
}
void flash_range_program(uint32_t off, const uint8_t *data, size_t len) {
    assert(off >= DISK_FLASH_START && off + len <= DISK_FLASH_START + DISK_FLASH_SIZE);
    if (!fail_program) memcpy(test_flash + off, data, len);
}
bool fj_xts_sector(const uint8_t key[32], const uint8_t tweak[16],
                   uint8_t buf[512], bool encrypt) {
    (void)encrypt;
    if (fail_crypto) return false;
    for (size_t i = 0; i < 512; i++) buf[i] ^= key[0] ^ tweak[i % 16];
    return true;
}
static void assert_empty(unsigned first, unsigned count) {
    uint8_t zero[512] = {0}, data[512];
    for (unsigned c = first; c < first + count; c++) {
        uint16_t value;
        assert(fat_read_entry(c, &value) && value == FAT_FREE);
        assert(read_sector_raw(cluster_lba(c), data) && !memcmp(data, zero, 512));
    }
}
int main(void) {
    static uint8_t data[FJ_MSC_BACKUP_MAX], out[FJ_MSC_BACKUP_MAX];
    size_t n;
    memset(data, 0x77, sizeof(data));
    memset(test_flash, 0x91, sizeof(test_flash));
    fj_msc_init();
    assert(!fj_msc_format());
    disk_unlocked = true;
    memset(disk_key, 0xaa, sizeof(disk_key));
    assert(fj_msc_format() && fj_msc_is_ready());
    assert_empty(2, 2);
    assert_empty(total_clusters + 1, 1);
    assert(!read_sector_raw(DISK_TOTAL_SECTORS, out));
    assert(!write_sector_raw(DISK_TOTAL_SECTORS, data));
    assert(!read_block_apply(DISK_DATA_BLOCKS, out));
    assert(fj_msc_backup_write(data, sizeof(data)));
    assert(fj_msc_backup_read(out, sizeof(out), &n) && n == sizeof(data));
    assert(!memcmp(data, out, n));
    assert(fj_msc_backup_write(data, 20118));
    assert_empty(42, 24);
    assert(fj_msc_backup_read(out, sizeof(out), &n) && n == 20118);
    const uint16_t invalid[] = {0, 1, 2, total_clusters + 2, 0xfff7, FAT_EOC};
    for (size_t i = 0; i < sizeof(invalid)/sizeof(*invalid); i++) {
        assert(fat_write_entry(3, invalid[i]));
        assert(!fj_msc_backup_read(out, sizeof(out), &n));
        assert(!fj_msc_backup_delete() && !fj_msc_backup_write(data, 1));
        assert(fj_msc_backup_exists());
    }
    assert(fat_write_entry(3, 4));
    assert(fj_msc_backup_delete());
    assert_empty(2, 64);

    /* CRC errors must not be blessed by a sector update. */
    uint32_t off = DISK_FLASH_START + (DISK_TOTAL_SECTORS - 1) * 512;
    test_flash[off] ^= 1;
    assert(!write_sector_raw(DISK_TOTAL_SECTORS - 1, data));
    assert(!read_sector_raw(DISK_TOTAL_SECTORS - 1, out));
    test_flash[off] ^= 1;

    assert(fj_msc_backup_write(data, sizeof(data)));
    assert(wq_enqueue(DISK_TOTAL_SECTORS - 1, data));
    fail_crypto = true;
    assert(!fj_msc_backup_delete());
    fj_msc_lock();
    assert(fj_msc_lock_pending() && !fj_msc_is_ready());
    fail_crypto = false;
    now += 1000001;
    fj_msc_task();
    assert(!fj_msc_lock_pending() && !disk_unlocked);
    for (size_t i = 0; i < sizeof(wq); i++) assert(((uint8_t *)wq)[i] == 0);
    assert(!disk_key[0]);
    memset(disk_key, 0xaa, sizeof(disk_key));
    assert(mount_filesystem());
    assert(find_backup_root_entry() == -1);
    assert_empty(2, 64);
    assert(read_sector_raw(DISK_TOTAL_SECTORS - 1, out) && !memcmp(data, out, 512));
    test_flash[DISK_FLASH_START + DISK_TABLE_START_BLOCK * DISK_BLOCK_SIZE] ^= 1;
    assert(!mount_filesystem());
    disk_unlocked = true;
    assert(fj_msc_format());
    assert_empty(total_clusters + 1, 1);
    fail_program = true;
    assert(!fj_msc_format() && !fj_msc_is_ready() && !disk_key[0]);
    puts("MSC format, CRC, backup chains and lock retry: ok");
}
