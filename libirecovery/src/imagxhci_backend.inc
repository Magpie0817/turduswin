/*
 * imagxhci_backend.inc — libirecovery 的 Windows 后端：走 imagxhci 驱动
 * （\\.\ImagXhci + IMAG_XHCI_* ioctl），替换原来依赖 Apple USB 驱动的
 * SetupDi / DeviceIoControl(0x2200A0) 路径。
 *
 * 这个文件以 #include 的形式含进 libirecovery.c（_WIN32 下），所以可以直接
 * 使用同文件里定义在上面的静态辅助函数（irecv_get_string_descriptor_ascii、
 * irecv_load_device_info_from_iboot_string 等）。
 *
 * 依赖的驱动 ioctl 与 xtest.c（D:/Dev/imagxhci/xhci）保持一致。
 */
#ifndef IMAGXHCI_BACKEND_INC
#define IMAGXHCI_BACKEND_INC

#include <winioctl.h>

#define IMAG_XHCI_INIT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_PORT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CTRL     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_INFO     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x905, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CFGEP    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETBSR   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_BULK     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETFLAGS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x918, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct {
	unsigned char  rt, req;
	unsigned short val, idx, len;
	unsigned long  timeout;
	unsigned long  outcc;
	unsigned long  outnt;
	unsigned long  dataLen;    /* 0 = 与 len 相同 */
	unsigned long  outresid;
} IMAG_CTRL_REQ;

typedef struct {
	unsigned long MaxSlots, MaxPorts, SlotId, Port, Connected;
	unsigned long CmdRingLo, EvtRingLo, DcbaLo, CrcrAtInit, CrcrNow, UsbStsNow, MaxScratch;
} IMAG_INFO;

/* 每个 client 的 imagxhci 附加状态（挂在全局，单设备场景够用） */
static struct {
	int port;          /* 当前寻址到的端口 */
	int ep_config[32]; /* 已配置过的端点（索引 = endpoint address） */
} imag_state;

static int imag_ioctl(HANDLE h, DWORD code, void *in, DWORD inLen, void *out, DWORD outLen, DWORD *got)
{
	DWORD g = 0;
	BOOL ok = DeviceIoControl(h, code, in, inLen, out, outLen, &g, NULL);
	if (got) *got = g;
	return ok ? 0 : (int)GetLastError();
}

/* 打开控制器并按"正常枚举"参数初始化：BSR=0（真发 SET_ADDRESS）、自动 Reset EP0 */
static HANDLE imag_open_ctrl(void)
{
	/* Modified 2026-12-29 (imagxhci): one-time startup credit on stderr */
	static int imag_banner_shown = 0;
	if (!imag_banner_shown) {
		imag_banner_shown = 1;
		fprintf(stderr, "Powered by imagxhci\n");
	}
	HANDLE h = CreateFileA("\\\\.\\ImagXhci", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
	ULONG zero = 0;
	if (h == INVALID_HANDLE_VALUE) {
		debug("%s: open \\\\.\\ImagXhci failed: %lu\n", __func__, GetLastError());
		return h;
	}
	if (imag_ioctl(h, IMAG_XHCI_INIT, NULL, 0, NULL, 0, NULL) != 0) {
		debug("%s: IMAG_XHCI_INIT failed\n", __func__);
		CloseHandle(h);
		return INVALID_HANDLE_VALUE;
	}
	imag_ioctl(h, IMAG_XHCI_SETBSR, &zero, sizeof(zero), NULL, 0, NULL);
	imag_ioctl(h, IMAG_XHCI_SETFLAGS, &zero, sizeof(zero), NULL, 0, NULL);
	return h;
}

static int imag_get_info(HANDLE h, IMAG_INFO *info)
{
	memset(info, 0, sizeof(*info));
	return imag_ioctl(h, IMAG_XHCI_INFO, NULL, 0, info, sizeof(*info), NULL);
}

/* mode: 0x103 = 强制复位端口 + 寻址；0x203 = 不复位只寻址；3 = 已寻址则跳过 */
static int imag_port_enable(HANDLE h, int port, int mode)
{
	ULONG die[2];
	ULONG diag[4];
	DWORD got = 0;
	memset(diag, 0, sizeof(diag));
	die[0] = (ULONG)port;
	die[1] = (ULONG)mode;
	if (imag_ioctl(h, IMAG_XHCI_PORT, die, sizeof(die), diag, sizeof(diag), &got) != 0)
		return -1;
	/* diag[0] = 完成到第几阶段，diag[3] = NTSTATUS */
	return (int)diag[3];
}

/* 核心控制传输。
 * 成功返回字节数（IN 为实收字节；OUT 为 wLength）；失败返回负值。
 * dlen: 数据阶段实际长度（0 = 与 wlen 相同；> wlen 是 A5 溢出用的原语，正常流程用不到）。
 * timeout_ms: 0 → 采用 5000ms 默认（libirecovery 的 "no_timeout" 语义是"别超时")。
 * pcc/presid: 可选带出 xHCI 完成码 / 原始 residual。
 */
static int imag_ctrl_xfer(HANDLE h, uint8_t rt, uint8_t req, uint16_t val, uint16_t idx,
                          unsigned char *data, uint16_t wlen, uint16_t dlen,
                          unsigned int timeout_ms, uint32_t *pcc, uint32_t *presid)
{
	static unsigned char inbuf[sizeof(IMAG_CTRL_REQ) + 4096];
	static unsigned char outbuf[sizeof(IMAG_CTRL_REQ) + 4096];
	IMAG_CTRL_REQ *q = (IMAG_CTRL_REQ *)inbuf;
	IMAG_CTRL_REQ *r;
	DWORD got = 0;
	DWORD inLen, outLen;
	int is_in = (rt & 0x80) ? 1 : 0;
	uint32_t cc, resid;

	if (!h || h == INVALID_HANDLE_VALUE) return -1;
	if (dlen == 0) dlen = wlen;
	if (dlen > 4096 || wlen > 4096) return -1;

	memset(inbuf, 0, sizeof(*q));
	q->rt = rt;
	q->req = req;
	q->val = val;
	q->idx = idx;
	q->len = wlen;
	/* timeout==0 在 libusb 语义是“等到设备回话为止”(PongoOS 的 SEPROM exploit
	   可能要 20s+ 才服务 EP0)；驱动默认 5s + 4 次重试只够 ~20s，会误报 usb
	   transfer error。改成单次等待 60s（不加 bit31：cc=4 事务错误仍需驱动自动重试）。 */
	q->timeout = timeout_ms ? timeout_ms : 60000;
	q->dataLen = dlen;               /* 驱动侧：0 才回退用 Length；这里总是显式给 */

	if (!is_in && dlen) {
		if (!data) return -1;
		memcpy(inbuf + sizeof(*q), data, dlen);
	}
	inLen = sizeof(*q) + (is_in ? 0 : (DWORD)dlen);
	outLen = sizeof(*q) + (is_in ? (DWORD)wlen : 0);

	if (imag_ioctl(h, IMAG_XHCI_CTRL, inbuf, inLen, outbuf, outLen, &got) != 0)
		return -1;

	r = (IMAG_CTRL_REQ *)outbuf;
	cc = (uint32_t)r->outcc;
	resid = (uint32_t)r->outresid;
	if (pcc) *pcc = cc;
	if (presid) *presid = resid;

	if (cc == 1 || cc == 13) {          /* Success / Short Packet */
		if (is_in) {
			int bytes = (int)wlen;
			if (cc == 13 && resid <= wlen) bytes = (int)(wlen - resid);
			if (bytes > 0 && data) memcpy(data, outbuf + sizeof(*q), bytes);
			return bytes;
		}
		return (int)wlen;
	}
	return -1;
}

static int imag_control_transfer(irecv_client_t client, uint8_t bm_request_type, uint8_t b_request,
                                 uint16_t w_value, uint16_t w_index, unsigned char *data,
                                 uint16_t w_length, unsigned int timeout)
{
	return imag_ctrl_xfer(client->handle, bm_request_type, b_request, w_value, w_index,
	                      data, w_length, 0, timeout, NULL, NULL);
}

/* 供 irecv_usb_control_transfer_retval / no_timeout 变体使用：返回 irecv_error_t 语义（0/-11/...） */
static int imag_control_transfer_retval(irecv_client_t client, uint8_t bm_request_type, uint8_t b_request,
                                        uint16_t w_value, uint16_t w_index, unsigned char *data,
                                        uint16_t w_length, unsigned int timeout, uint32_t *rv)
{
	uint32_t cc = 0, resid = 0;
	int n, tries = 0;
	for (;;) {
		cc = 0; resid = 0;
		n = imag_ctrl_xfer(client->handle, bm_request_type, b_request, w_value, w_index,
		                   data, w_length, 0, timeout, &cc, &resid);
		if (n >= 0) break;
		/* PongoOS（checkra1n）偶尔在忙的时候把控制请求 STALL 掉，稍等再发一次
		   就好（驱动在 STALL 后已 Reset EP0，重发是干净的）。只对 Pongo 模式做。 */
		if (client && client->mode == IRECV_K_PONGO_MODE && cc == 6 && tries < 25) {
			tries++;
			debug("imag_ctrl STALL retry %d rt=%02x req=%02x w=%u\n",
			      tries, bm_request_type, b_request, w_length);
			/* STALL 常发生在 bulk 刚结束后的 0xa1/2；给设备 USB 栈一点时间，
			   不要 2ms 连发把它再次打挂。 */
			Sleep(10);
			continue;
		}
		break;
	}
	if (n >= 0) {
		if (rv) *rv = (uint32_t)n;
		return IRECV_E_SUCCESS;
	}
	debug("imag_ctrl fail rt=%02x req=%02x v=%04x i=%04x w=%u -> cc=0x%x resid=%u (tries=%d)\n",
	      bm_request_type, b_request, w_value, w_index, w_length, cc, resid, tries);
	if ((cc & 0xFFFF0000u) == 0xFFFF0000u) return IRECV_E_TIMEOUT;
	if (cc == 6) return IRECV_E_USB_STATUS;   /* STALL */
	return IRECV_E_UNKNOWN_ERROR;
}

/* 端点没有配置过就先配置（把配置描述符里的 wMaxPacketSize 找出来） */
static void imag_ep_configure(irecv_client_t client, unsigned char endpoint)
{
	unsigned char cfg[256];
	int n, i;
	if (imag_state.ep_config[endpoint & 0x1F]) return;
	n = imag_ctrl_xfer(client->handle, 0x80, 0x06, 0x0200, 0x00, cfg, sizeof(cfg), 0, 1500, NULL, NULL);
	if (n > 4) {
		int total = cfg[2] | (cfg[3] << 8);
		if (total > n) total = n;
		i = 0;
		while (i + 2 <= total) {
			int blen = cfg[i], btype = cfg[i + 1];
			if (blen <= 0) break;
			if (btype == 5 && i + 7 <= total) {           /* endpoint descriptor */
				unsigned char ep = cfg[i + 2];
				int mps = cfg[i + 4] | (cfg[i + 5] << 8);
				if (ep == endpoint) {
					ULONG req[4];
					req[0] = (ULONG)ep;
					req[1] = 0xFFFFFFFFu;                 /* 配置批量端点 */
					req[2] = (ULONG)mps;
					req[3] = 0;
					imag_ioctl(client->handle, IMAG_XHCI_BULK, req, sizeof(req), req, sizeof(req), NULL);
					imag_state.ep_config[endpoint & 0x1F] = 1;
					break;
				}
			}
			i += blen;
		}
	}
}

/* 批量传输：成功返回 0（*transferred = 实际字节），失败返回负值。
 * 端点参数传 USB 端点地址（0x04 out / 0x81 in / 0x02 等）。
 * 注意：驱动侧目前 XhciConfigBulk 只按 OUT 端点算 DCI（ep*2），IN 端点
 * 需要驱动补 direction（见任务：驱动补 bulk IN）。这里先把参数按端点地址传下去。
 */
static int imag_bulk_xfer(irecv_client_t client, unsigned char endpoint, unsigned char *data,
                          int length, int *transferred, unsigned int timeout)
{
    unsigned char inbuf[16 + 0x8000];
    unsigned char outbuf[16 + 0x8000];
    ULONG *h;
    DWORD got = 0;
    int is_in = (endpoint & 0x80) ? 1 : 0;
    int done = 0, total = 0;

    if (transferred) *transferred = 0;
    if (length < 0) return -1;

    imag_ep_configure(client, endpoint);

    /* Pongo 会一次请求 1MB+ 的 bulk 传输；单次 ioctl 缓冲受限，按 32KB 分段 */
    while (done < length || (length == 0 && done == 0)) {
        int n = length - done;
        int chunk = 0x8000;
        if (n > chunk) n = chunk;

        memset(inbuf, 0, 16);
        h = (ULONG *)inbuf;
        h[0] = (ULONG)endpoint;
        if (is_in) {
            h[1] = 0xFFFFFFFEu;
            h[2] = (ULONG)n;
            got = 0;
            if (imag_ioctl(client->handle, IMAG_XHCI_BULK, inbuf, 16, outbuf, 16 + (DWORD)n, &got) != 0) {
                if (transferred) *transferred = total;
                return -1;
            }
            h = (ULONG *)outbuf;
            if (h[2] == 1 || h[2] == 13) {
                ULONG rn = h[3] <= (ULONG)n ? h[3] : (ULONG)n;
                if (rn && data) memcpy(data + done, outbuf + 16, rn);
                total += (int)rn;
                done += (int)rn;
                if ((int)rn < n) break;
            } else {
                if (transferred) *transferred = total;
                return -1;
            }
        } else {
            h[1] = (ULONG)n;
            h[2] = 0;
            if (n && data) memcpy(inbuf + 16, data + done, n);
            if (imag_ioctl(client->handle, IMAG_XHCI_BULK, inbuf, 16 + (DWORD)n, outbuf, 16, &got) != 0) {
                if (transferred) *transferred = total;
                return -1;
            }
            h = (ULONG *)outbuf;
            if (h[2] == 1 || h[2] == 13) {
                total += n;
                done += n;
            } else {
                if (transferred) *transferred = total;
                return -1;
            }
        }
        if (length == 0) break;
    }
    if (!is_in && client && client->mode == IRECV_K_PONGO_MODE) Sleep(2);
    if (transferred) *transferred = total;
    return 0;
}

static int imag_pongo_send_buffer(irecv_client_t client, unsigned char *data, int length, uint32_t *rv)
{
	int sent = 0;
	int r = imag_bulk_xfer(client, 0x02, data, length, &sent, USB_TIMEOUT);
	if (rv) *rv = (uint32_t)sent;
	return r;
}

static irecv_error_t imag_reset_device(irecv_client_t client)
{
	IMAG_INFO info;
	if (!client || !client->handle) return IRECV_E_NO_DEVICE;
	if (imag_get_info(client->handle, &info) != 0 || info.MaxPorts == 0) return IRECV_E_NO_DEVICE;
	/* 用当前端口做一次强制复位 + 重新寻址 */
	if (imag_port_enable(client->handle, imag_state.port ? imag_state.port : 1, 0x103) != 0)
		return IRECV_E_UNKNOWN_ERROR;
	return IRECV_E_SUCCESS;
}

static irecv_error_t imag_usb_set_configuration(irecv_client_t client, int configuration)
{
	/* 标准 SET_CONFIGURATION：DFU 下无副作用，恢复模式需要它激活批量端点 */
	int r = imag_control_transfer(client, 0x00, 0x09, (uint16_t)configuration, 0, NULL, 0, USB_TIMEOUT);
	if (r < 0) return IRECV_E_USB_CONFIGURATION;
	client->usb_config = configuration;
	return IRECV_E_SUCCESS;
}

static int imag_ecid_match_ok(uint64_t ecid, irecv_client_t client, uint16_t pid)
{
	if (pid == KIS_PRODUCT_ID) return 1;
	if (ecid == 0) return 1;
	if (ecid == IRECV_K_WTF_MODE) return 0;   /* 调用者已处理 WTF 特例 */
	return client->device_info.ecid == ecid;
}

static int imag_pid_supported(uint16_t pid)
{
	switch (pid) {
	case IRECV_K_DFU_MODE:
	case IRECV_K_WTF_MODE:
	case IRECV_K_RECOVERY_MODE_1:
	case IRECV_K_RECOVERY_MODE_2:
	case IRECV_K_RECOVERY_MODE_3:
	case IRECV_K_RECOVERY_MODE_4:
	case IRECV_K_PORT_DFU_MODE:
	case KIS_PRODUCT_ID:
	case IRECV_K_PONGO_MODE:
		return 1;
	default:
		return 0;
	}
}

static irecv_error_t imag_open_with_ecid(irecv_client_t* pclient, uint64_t ecid)
{
	HANDLE h;
	IMAG_INFO info;
	unsigned int p;

	*pclient = NULL;
	h = imag_open_ctrl();
	if (h == INVALID_HANDLE_VALUE) return IRECV_E_UNABLE_TO_CONNECT;

	if (imag_get_info(h, &info) != 0 || info.MaxPorts == 0) {
		CloseHandle(h);
		return IRECV_E_UNABLE_TO_CONNECT;
	}
	debug("%s: MaxPorts=%lu Connected=%08lx\n", __func__, info.MaxPorts, info.Connected);

	for (p = 1; p <= info.MaxPorts; p++) {
		unsigned char dd[18];
		uint16_t vid, pid;
		int n;
		irecv_client_t client;

		if (!(info.Connected & (1u << (p - 1)))) continue;

		/* 已寻址的端口 driver 直接跳过复位；没寻址/新插入的会复位+寻址 */
		if (imag_port_enable(h, (int)p, 0x103) != 0) continue;

		memset(dd, 0, sizeof(dd));
		n = imag_ctrl_xfer(h, 0x80, 0x06, 0x0100, 0, dd, sizeof(dd), 0, 1500, NULL, NULL);
		if (n < (int)sizeof(dd)) continue;
		vid = (uint16_t)(dd[8] | (dd[9] << 8));
		pid = (uint16_t)(dd[10] | (dd[11] << 8));
		if (vid != APPLE_VENDOR_ID) continue;
		if (!imag_pid_supported(pid)) continue;

		if (ecid == IRECV_K_WTF_MODE) {
			if (pid != IRECV_K_WTF_MODE) continue;
			ecid = 0;
		}
		if (ecid != 0 && pid == IRECV_K_WTF_MODE) continue;   /* WTF 模式拿不到 ECID */

		client = (irecv_client_t)malloc(sizeof(struct irecv_client_private));
		if (!client) { CloseHandle(h); return IRECV_E_OUT_OF_MEMORY; }
		memset(client, 0, sizeof(struct irecv_client_private));
		client->handle = h;
		client->mode = pid;
		client->usb_interface = 0;
		imag_state.port = (int)p;
		memset(imag_state.ep_config, 0, sizeof(imag_state.ep_config));

		if (pid != KIS_PRODUCT_ID) {
			char serial_str[256];
			memset(serial_str, 0, sizeof(serial_str));
			if (dd[16]) {
				irecv_get_string_descriptor_ascii(client, dd[16], (unsigned char *)serial_str, 255);
			}
			irecv_load_device_info_from_iboot_string(client, serial_str);
		}

		if (ecid != 0 && pid != KIS_PRODUCT_ID && client->device_info.ecid != ecid) {
			free(client);
			continue;
		}

		debug("%s: found Apple device on port %u: %04x:%04x\n", __func__, p, vid, pid);
		*pclient = client;
		return IRECV_E_SUCCESS;
	}

	CloseHandle(h);
	return IRECV_E_UNABLE_TO_CONNECT;
}

#endif /* IMAGXHCI_BACKEND_INC */
