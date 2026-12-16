#pragma once
#define CFG_TUD_MSC 1
#define SCSI_SENSE_NOT_READY 2
#define tud_msc_set_sense(lun, sense, asc, ascq) ((void)(lun))
#include <stdbool.h>
#include <stdint.h>
bool tud_cdc_connected(void);
bool tud_cdc_write_available(void);
void tud_cdc_write_char(char c);
void tud_cdc_write_flush(void);
void tud_task(void);
bool tud_cdc_available(void);
void tud_cdc_read(void *buf, unsigned n);
