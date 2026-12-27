/* usbmuxd_lite.c — usbmuxd-lite: usbmuxd 兼容守护进程（设备侧走 imagxhci 驱动）
 *
 * 监听 127.0.0.1:27015（Windows 上 libusbmuxd 默认端口）。
 * 客户端侧实现 usbmuxd 协议（plist v1 + 二进制 v0 的 Connect/Listen/Result）。
 * 设备侧实现 USB mux 协议：version 握手（major=2）+ SETUP + 类 TCP 连接 SYN/SYNACK/ACK。
 *
 * 驱动侧：\\.\ImagXhci 的 IMAG_XHCI_BULK ioctl：
 *   h[0]=端点地址, h[1]=0xFFFFFFFE 表示 IN, h[2]=长度, h[3]=超时ms(0=默认5000)
 *   OUT: h[1]=长度, h[0]=端点地址
 */
#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <plist/plist.h>

#define IMAG_XHCI_INIT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_PORT     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CTRL     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_INFO     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x905, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETBSR   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_BULK     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETFLAGS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x918, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct {
    uint8_t  rt, req;
    uint16_t val, idx, len;
    uint32_t timeout, outcc, outnt, dataLen, outresid;
} IMAG_CTRL_REQ;

typedef struct {
    uint32_t MaxSlots, MaxPorts, SlotId, Port, Connected;
    uint32_t CmdRingLo, EvtRingLo, DcbaLo, CrcrAtInit, CrcrNow, UsbStsNow, MaxScratch;
} IMAG_INFO;

/* usbmuxd 客户端协议 */
#define USBMUX_PORT 27015
#define MESSAGE_RESULT       1
#define MESSAGE_CONNECT      2
#define MESSAGE_LISTEN       3
#define MESSAGE_DEVICE_ADD   4
#define MESSAGE_DEVICE_REMOVE 5
#define MESSAGE_DEVICE_PAIRED 6
#define MESSAGE_PLIST        8

#define RESULT_OK          0
#define RESULT_BADCOMMAND  1
#define RESULT_BADDEV      2
#define RESULT_CONNREFUSED 3
#define RESULT_BADVERSION  6

struct usbmuxd_header {
    uint32_t length, version, message, tag;
};

/* 设备侧 mux 协议 */
#define USB_MRU 16384
#define USB_MTU (3 * 16384)
#define DEV_MRU 262144

#define MUX_PROTO_VERSION 0
#define MUX_PROTO_CONTROL 1
#define MUX_PROTO_SETUP   2
#define MUX_PROTO_TCP     6

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PSH 0x08
#define TH_ACK 0x10

#define CONN_FREE       0
#define CONN_CONNECTING 1
#define CONN_CONNECTED  2
#define CONN_REFUSED    3
#define CONN_DEAD       4

#pragma pack(push, 1)
struct mux_header {
    uint32_t protocol, length, magic;
    uint16_t tx_seq, rx_seq;
};
struct version_header {
    uint32_t major, minor, padding;
};
struct tcphdr {
    uint16_t th_sport, th_dport;
    uint32_t th_seq, th_ack;
    uint8_t  th_off, th_flags;
    uint16_t th_win, th_sum, th_urp;
};
#pragma pack(pop)

typedef struct muxconn {
    int used;
    int state;
    SOCKET sock;
    uint16_t sport, dport;
    uint32_t tx_seq, tx_ack, tx_acked;
    uint32_t rx_seq, rx_ack, rx_win;
    uint32_t tx_win;
    uint32_t max_payload;
    int ready;              /* 1 = 已把 RESULT_OK 发给客户端，设备数据可以直接写 socket */
    unsigned char *pre;     /* ready 之前设备推来的数据先攒在这里（如 ASR 的 Initiate plist） */
    uint32_t prelen, precap;
} muxconn;

typedef struct muxdev {
    int used;
    int gen;
    int port;
    uint16_t pid;
    uint32_t id;
    char serial[128];
    int state;           /* 0 = 等 version 回复, 1 = active */
    int version;         /* mux 协议版本（收到回复后） */
    int ep_in, ep_out, mps_in, mps_out;
    uint32_t tx_seq, rx_seq;
    unsigned char pktbuf[DEV_MRU];
    int pktlen;
    HANDLE thr;
    muxconn conns[16];
    uint16_t next_sport;
} muxdev;

/* ---------------- 全局 ---------------- */
static HANDLE g_h = INVALID_HANDLE_VALUE;
static HANDLE g_mux_ev = NULL;   /* 有 mux 会话时置位：libirecovery 的事件扫描据此让路 */
static CRITICAL_SECTION g_usb;    /* 驱动 IO 串行化 */
static CRITICAL_SECTION g_lock;   /* 设备/连接状态 */
static CRITICAL_SECTION g_loglock;
static FILE *g_logf = NULL;
static volatile int g_run = 1;
static muxdev g_dev;
static uint32_t g_next_dev_id = 1;
static SOCKET g_listeners[8];
static SOCKET g_listen = INVALID_SOCKET;
static void logmsg(const char *fmt, ...);
static plist_t g_pairs = NULL;   /* dict: record_id -> PairRecordData (data)；g_lock 保护 */
#define PAIRFILE "usbmuxd_lite_pairs.plist"

static void pairs_load(void)
{
    plist_t p = NULL;
    plist_format_t fmt = PLIST_FORMAT_XML;
    if (plist_read_from_file(PAIRFILE, &p, &fmt) == PLIST_ERR_SUCCESS && p && plist_get_node_type(p) == PLIST_DICT) {
        g_pairs = p;
        logmsg("pair records loaded: %u", plist_dict_get_size(g_pairs));
    } else {
        g_pairs = plist_new_dict();
    }
}

static void pairs_save(void)
{
    if (!g_pairs) return;
    if (plist_write_to_file(g_pairs, PAIRFILE, PLIST_FORMAT_XML, PLIST_OPT_NONE) != PLIST_ERR_SUCCESS)
        logmsg("pair records save failed");
}

static void logmsg(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    SYSTEMTIME st;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    EnterCriticalSection(&g_loglock);
    GetLocalTime(&st);
    if (g_logf) {
        fprintf(g_logf, "%02d:%02d:%02d.%03d %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
        fflush(g_logf);
    }
    fprintf(stderr, "%s\n", buf);
    fflush(stderr);
    LeaveCriticalSection(&g_loglock);
}

/* ---------------- 驱动访问 ---------------- */
static int imag_ioctl(DWORD code, void *in, DWORD inLen, void *out, DWORD outLen, DWORD *got)
{
    DWORD g = 0;
    BOOL ok = DeviceIoControl(g_h, code, in, inLen, out, outLen, &g, NULL);
    if (got) *got = g;
    return ok ? 0 : (int)GetLastError();
}

static int imag_open(void)
{
    uint32_t zero = 0;
    g_h = CreateFileA("\\\\.\\ImagXhci", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (g_h == INVALID_HANDLE_VALUE) return -1;
    if (imag_ioctl(IMAG_XHCI_INIT, NULL, 0, NULL, 0, NULL) != 0) return -1;
    imag_ioctl(IMAG_XHCI_SETBSR, &zero, 4, NULL, 0, NULL);
    imag_ioctl(IMAG_XHCI_SETFLAGS, &zero, 4, NULL, 0, NULL);
    return 0;
}

static int imag_info(IMAG_INFO *info)
{
    memset(info, 0, sizeof(*info));
    return imag_ioctl(IMAG_XHCI_INFO, NULL, 0, info, sizeof(*info), NULL);
}

static int imag_port(int port, int mode, int *pstage)
{
    uint32_t die[2], diag[4];
    DWORD got = 0;
    die[0] = (uint32_t)port; die[1] = (uint32_t)mode;
    memset(diag, 0, sizeof(diag));
    if (imag_ioctl(IMAG_XHCI_PORT, die, sizeof(die), diag, sizeof(diag), &got) != 0) return -1;
    if (pstage) *pstage = (int)diag[0];
    return (int)diag[3];
}

static int imag_ctrl_xfer(uint8_t rt, uint8_t req, uint16_t val, uint16_t idx,
                          void *data, uint16_t wlen, uint32_t timeout_ms, uint32_t *pcc)
{
    static unsigned char inbuf[sizeof(IMAG_CTRL_REQ) + 4096];
    static unsigned char outbuf[sizeof(IMAG_CTRL_REQ) + 4096];
    IMAG_CTRL_REQ *q = (IMAG_CTRL_REQ *)inbuf;
    IMAG_CTRL_REQ *r;
    DWORD got = 0, inLen, outLen;
    int is_in = (rt & 0x80) ? 1 : 0;
    uint32_t cc, resid;

    if (wlen > 4096) return -1;
    memset(inbuf, 0, sizeof(IMAG_CTRL_REQ));
    q->rt = rt; q->req = req; q->val = val; q->idx = idx; q->len = wlen;
    q->timeout = timeout_ms ? timeout_ms : 2000;
    q->dataLen = wlen;
    if (!is_in && wlen && data) memcpy(inbuf + sizeof(IMAG_CTRL_REQ), data, wlen);
    inLen = (DWORD)sizeof(IMAG_CTRL_REQ) + (is_in ? 0 : wlen);
    outLen = (DWORD)sizeof(IMAG_CTRL_REQ) + (is_in ? wlen : 0);
    if (imag_ioctl(IMAG_XHCI_CTRL, inbuf, inLen, outbuf, outLen, &got) != 0) return -1;
    r = (IMAG_CTRL_REQ *)outbuf;
    cc = r->outcc; resid = r->outresid;
    if (pcc) *pcc = cc;
    if (cc == 1 || cc == 13) {
        if (is_in) {
            int bytes = (int)wlen;
            if (cc == 13 && resid <= wlen) bytes = (int)(wlen - resid);
            if (bytes > 0 && data) memcpy(data, outbuf + sizeof(IMAG_CTRL_REQ), bytes);
            return bytes;
        }
        return (int)wlen;
    }
    return -1;
}

static int imag_config_ep(int ep_addr, int mps)
{
    uint32_t in[4], out[4] = {0, 0, 0, 0};
    DWORD got = 0;
    int err;
    in[0] = (uint32_t)ep_addr; in[1] = 0xFFFFFFFFu; in[2] = (uint32_t)(mps ? mps : 512); in[3] = 0;
    err = imag_ioctl(IMAG_XHCI_BULK, in, 16, out, 16, &got);
    if (err != 0 || out[2] != 1) {
        logmsg("config_ep %02x mps=%d err=%d cc=0x%08x got=%lu", ep_addr, mps, err, out[2], (unsigned long)got);
        return -1;
    }
    return 0;
}

static int imag_bulk_out(int ep_addr, const void *data, int len, uint32_t *pcc)
{
    static unsigned char inbuf[16 + 0x10000];
    unsigned char outbuf[16];
    uint32_t *h = (uint32_t *)inbuf;
    DWORD got = 0;
    if (pcc) *pcc = 0;
    if (len < 0 || len > 0x10000) return -1;
    memset(inbuf, 0, 16);
    h[0] = (uint32_t)ep_addr; h[1] = (uint32_t)len; h[2] = 0; h[3] = 0;
    if (len && data) memcpy(inbuf + 16, data, len);
    if (imag_ioctl(IMAG_XHCI_BULK, inbuf, 16 + len, outbuf, 16, &got) != 0) return -1;
    h = (uint32_t *)outbuf;
    if (pcc) *pcc = h[2];
    return (h[2] == 1 || h[2] == 13) ? 0 : -1;
}

static int imag_bulk_in(int ep_addr, void *buf, int len, uint32_t timeout_ms, int *got_out, uint32_t *pcc)
{
    static unsigned char inbuf[16];
    static unsigned char outbuf[16 + 0x10000];
    uint32_t *h = (uint32_t *)inbuf;
    DWORD got = 0;
    if (got_out) *got_out = 0;
    if (pcc) *pcc = 0;
    if (len < 0 || len > 0x10000) return -1;
    memset(inbuf, 0, 16);
    h[0] = (uint32_t)ep_addr; h[1] = 0xFFFFFFFEu; h[2] = (uint32_t)len; h[3] = timeout_ms;
    if (imag_ioctl(IMAG_XHCI_BULK, inbuf, 16, outbuf, 16 + len, &got) != 0) return -1;
    h = (uint32_t *)outbuf;
    if (pcc) *pcc = h[2];
    if (h[2] == 1 || h[2] == 13) {
        uint32_t n = h[3];
        if (n > (uint32_t)len) n = (uint32_t)len;
        if (n && buf) memcpy(buf, outbuf + 16, n);
        if (got_out) *got_out = (int)n;
        return 0;
    }
    return -1;
}

/* ---------------- 小工具 ---------------- */
static int send_all(SOCKET s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    while (len > 0) {
        int n = send(s, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= n;
    }
    return 0;
}

static int recv_all(SOCKET s, void *buf, int len)
{
    char *p = (char *)buf;
    while (len > 0) {
        int n = recv(s, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= n;
    }
    return 0;
}

static int is_mux_pid(uint16_t pid)
{
    if (pid >= 0x1290 && pid <= 0x12bf) return 1;
    if (pid == 0x8600) return 1;
    if (pid >= 0x1901 && pid <= 0x1905) return 1;
    return 0;
}

/* DFU / 恢复模式：这些设备不跑 mux，而且可能正在被 irecovery/xtest 使用。
   探测只是“看一眼”，绝不能复位端口，也别频繁打扰 EP0。 */
static int is_dfu_pid(uint16_t pid)
{
    switch (pid) {
    case 0x1227: /* DFU（含 checkm8 pwned DFU） */
    case 0x1222: /* WTF */
    case 0x1280: case 0x1281: case 0x1282: case 0x1283: /* Recovery / Restore */
    case 0x1338: /* 部分老设备的 Recovery */
        return 1;
    }
    return 0;
}

/* ---------------- 客户端协议（usbmuxd 侧） ---------------- */
static int send_plist(SOCKET s, uint32_t tag, plist_t plist)
{
    char *xml = NULL;
    uint32_t len = 0;
    struct usbmuxd_header hdr;
    if (plist_to_xml(plist, &xml, &len) != PLIST_ERR_SUCCESS || !xml) return -1;
    hdr.length = 16 + len; hdr.version = 1; hdr.message = MESSAGE_PLIST; hdr.tag = tag;
    send_all(s, &hdr, 16);
    send_all(s, xml, (int)len);
    free(xml);
    return 0;
}

static int send_result(SOCKET s, uint32_t tag, uint32_t result, int plist_mode)
{
    if (plist_mode) {
        plist_t dict = plist_new_dict();
        plist_dict_set_item(dict, "MessageType", plist_new_string("Result"));
        plist_dict_set_item(dict, "Number", plist_new_uint(result));
        send_plist(s, tag, dict);
        plist_free(dict);
    } else {
        struct usbmuxd_header hdr;
        uint32_t r = result;
        hdr.length = 20; hdr.version = 0; hdr.message = MESSAGE_RESULT; hdr.tag = tag;
        send_all(s, &hdr, 16);
        send_all(s, &r, 4);
    }
    return 0;
}

/* 调用者需持有 g_lock */
static plist_t make_attached_plist_locked(void)
{
    plist_t d = plist_new_dict();
    plist_t props = plist_new_dict();
    plist_dict_set_item(d, "MessageType", plist_new_string("Attached"));
    plist_dict_set_item(d, "DeviceID", plist_new_uint(g_dev.id));
    plist_dict_set_item(props, "ConnectionSpeed", plist_new_uint(480000000ull));
    plist_dict_set_item(props, "ConnectionType", plist_new_string("USB"));
    plist_dict_set_item(props, "DeviceID", plist_new_uint(g_dev.id));
    plist_dict_set_item(props, "LocationID", plist_new_uint((uint64_t)g_dev.port));
    plist_dict_set_item(props, "ProductID", plist_new_uint(g_dev.pid));
    plist_dict_set_item(props, "SerialNumber", plist_new_string(g_dev.serial));
    plist_dict_set_item(d, "Properties", props);
    return d;
}

static void notify_listeners_attached(void)
{
    int i;
    for (i = 0; i < 8; i++) {
        if (g_listeners[i] != INVALID_SOCKET) {
            plist_t d = make_attached_plist_locked();
            send_plist(g_listeners[i], 0, d);
            plist_free(d);
        }
    }
}

static void notify_listeners_detached(uint32_t id)
{
    int i;
    for (i = 0; i < 8; i++) {
        if (g_listeners[i] != INVALID_SOCKET) {
            plist_t d = plist_new_dict();
            plist_dict_set_item(d, "MessageType", plist_new_string("Detached"));
            plist_dict_set_item(d, "DeviceID", plist_new_uint(id));
            send_plist(g_listeners[i], 0, d);
            plist_free(d);
        }
    }
}

static void send_device_list(SOCKET s, uint32_t tag)
{
    plist_t dict = plist_new_dict();
    plist_t arr = plist_new_array();
    EnterCriticalSection(&g_lock);
    if (g_dev.used && g_dev.state == 1) {
        plist_array_append_item(arr, make_attached_plist_locked());
    }
    LeaveCriticalSection(&g_lock);
    plist_dict_set_item(dict, "DeviceList", arr);
    send_plist(s, tag, dict);
    plist_free(dict);
}

/* ---------------- 设备侧 mux ---------------- */
/* 调用者持有 g_lock */
static int send_tcp_locked(muxconn *c, uint8_t flags, const void *data, int len);

/* 发送 mux 包（bulk OUT）。调用者持有 g_lock（内部会拿 g_usb）。 */
static int mux_send_packet_locked(uint32_t proto, const void *hdr, int hdrlen, const void *data, int datalen)
{
    static unsigned char buf[16 + 20 + 49152];
    int ver = g_dev.version;
    int hsz = (ver < 2) ? 8 : 16;
    int total = hsz + hdrlen + datalen;
    struct mux_header *mh = (struct mux_header *)buf;
    uint32_t cc = 0;
    int r;

    if (total > (int)sizeof(buf) - 8) return -1;
    memset(buf, 0, 16);
    mh->protocol = htonl(proto);
    mh->length = htonl((uint32_t)total);
    if (ver >= 2) {
        mh->magic = htonl(0xfeedface);
        if (proto == MUX_PROTO_SETUP) { g_dev.tx_seq = 0; g_dev.rx_seq = 0xFFFF; }
        mh->tx_seq = htons((uint16_t)g_dev.tx_seq);
        mh->rx_seq = htons((uint16_t)g_dev.rx_seq);
        g_dev.tx_seq++;
    }
    if (hdrlen) memcpy(buf + hsz, hdr, hdrlen);
    if (datalen) memcpy(buf + hsz + hdrlen, data, datalen);

    EnterCriticalSection(&g_usb);
    r = imag_bulk_out(g_dev.ep_out, buf, total, &cc);
    if (r == 0 && g_dev.mps_out && (total % g_dev.mps_out) == 0) {
        uint32_t cc2 = 0;
        imag_bulk_out(g_dev.ep_out, buf, 0, &cc2);   /* ZLP */
    }
    LeaveCriticalSection(&g_usb);
    if (r != 0) logmsg("mux out failed cc=%08x total=%d", cc, total);
    return r;
}

static int send_tcp_locked(muxconn *c, uint8_t flags, const void *data, int len)
{
    struct tcphdr th;
    memset(&th, 0, sizeof(th));
    th.th_sport = htons(c->sport);
    th.th_dport = htons(c->dport);
    th.th_seq = htonl(c->tx_seq);
    th.th_ack = htonl(c->tx_ack);
    th.th_off = (uint8_t)((sizeof(th) / 4) << 4);
    th.th_flags = flags;
    th.th_win = htons((uint16_t)(c->tx_win >> 8));
    return mux_send_packet_locked(MUX_PROTO_TCP, &th, sizeof(th), data, len);
}

/* 调用者持有 g_lock */
static int conn_find_locked(uint16_t sport, uint16_t dport)
{
    int i;
    for (i = 0; i < 16; i++) {
        muxconn *c = &g_dev.conns[i];
        if (c->used && c->sport == sport && c->dport == dport) return i;
    }
    return -1;
}

static int conn_alloc_locked(SOCKET sock, uint16_t dport)
{
    int i;
    for (i = 0; i < 16; i++) {
        muxconn *c = &g_dev.conns[i];
        if (c->used) continue;
        memset(c, 0, sizeof(*c));
        c->used = 1;
        c->state = CONN_CONNECTING;
        c->sock = sock;
        c->sport = g_dev.next_sport++;
        if (g_dev.next_sport == 0) g_dev.next_sport = 1;
        c->dport = dport;
        c->tx_win = 131072;
        c->max_payload = USB_MTU - 16 - (uint32_t)sizeof(struct tcphdr);
        return i;
    }
    return -1;
}

static void device_tcp_input_locked(const unsigned char *buf, int len)
{
    int hsz = (g_dev.version < 2) ? 8 : 16;
    const struct tcphdr *th;
    const unsigned char *payload;
    uint32_t plen;
    uint16_t sport, dport;
    int i;
    muxconn *c;

    if (len < hsz + (int)sizeof(struct tcphdr)) return;
    th = (const struct tcphdr *)(buf + hsz);
    payload = buf + hsz + sizeof(struct tcphdr);
    plen = (uint32_t)(len - hsz - (int)sizeof(struct tcphdr));
    sport = ntohs(th->th_dport);
    dport = ntohs(th->th_sport);

    i = conn_find_locked(sport, dport);
    logmsg("tcp in sport=%u dport=%u seq=%u ack=%u flags=%02x win=%u len=%u conn=%d",
           sport, dport, ntohl(th->th_seq), ntohl(th->th_ack), th->th_flags,
           (unsigned)(ntohs(th->th_win) << 8), plen, i);
    if (i < 0) {
        if (!(th->th_flags & TH_RST)) {
            struct tcphdr r;
            memset(&r, 0, sizeof(r));
            r.th_sport = htons(sport); r.th_dport = htons(dport);
            r.th_ack = htonl(ntohl(th->th_seq));
            r.th_off = (sizeof(r) / 4) << 4;
            r.th_flags = TH_RST;
            mux_send_packet_locked(MUX_PROTO_TCP, &r, sizeof(r), NULL, 0);
        }
        return;
    }
    c = &g_dev.conns[i];
    c->rx_seq = ntohl(th->th_seq);
    c->rx_ack = ntohl(th->th_ack);
    c->rx_win = (uint32_t)ntohs(th->th_win) << 8;

    if (c->state == CONN_CONNECTING) {
        if (th->th_flags != (TH_SYN | TH_ACK)) {
            c->state = CONN_REFUSED;
            logmsg("connect refused by device flags=%02x", th->th_flags);
        } else {
            c->tx_seq++;
            c->tx_ack++;
            send_tcp_locked(c, TH_ACK, NULL, 0);
            c->state = CONN_CONNECTED;
            logmsg("conn %u->%u CONNECTED", c->sport, c->dport);
        }
        return;
    }
    if (c->state == CONN_CONNECTED) {
        if (th->th_flags != TH_ACK) {
            logmsg("conn reset by device flags=%02x", th->th_flags);
            c->state = CONN_DEAD;
            shutdown(c->sock, SD_BOTH);
            return;
        }
        if (plen) {
            if (!c->ready) {
                /* 客户端还没收到 usbmuxd 的 RESULT_OK：先缓存，发完 RESULT_OK 再补写，
                   否则这些字节会插在 Result plist 前面把协议流搞乱。
                   ASR 端口连上后设备 ~1ms 就推 Initiate plist，必中这个竞态。 */
                if (c->prelen + plen > (1u << 20)) {
                    logmsg("conn %u->%u pre buffer overflow (%u+%u)", c->sport, c->dport, c->prelen, plen);
                    c->state = CONN_DEAD;
                    shutdown(c->sock, SD_BOTH);
                    return;
                }
                if (c->prelen + plen > c->precap) {
                    uint32_t nc = c->precap ? c->precap * 2 : 4096;
                    while (nc < c->prelen + plen) nc *= 2;
                    unsigned char *np = (unsigned char *)realloc(c->pre, nc);
                    if (!np) {
                        c->state = CONN_DEAD;
                        shutdown(c->sock, SD_BOTH);
                        return;
                    }
                    c->pre = np;
                    c->precap = nc;
                }
                memcpy(c->pre + c->prelen, payload, plen);
                c->prelen += plen;
            } else if (send_all(c->sock, payload, (int)plen) != 0) {
                c->state = CONN_DEAD;
                shutdown(c->sock, SD_BOTH);
                return;
            }
            c->tx_ack += plen;      /* 对设备数据的确认号要按已交付字节推进 */
        }
        send_tcp_locked(c, TH_ACK, NULL, 0);
    }
}

/* 处理一个完整 mux 帧。调用者持有 g_lock */
static void mux_handle_frame_locked(const unsigned char *buf, int len, uint32_t proto)
{
    const struct mux_header *mh = (const struct mux_header *)buf;
    int hsz;

    if (g_dev.version >= 2) g_dev.rx_seq = ntohs(mh->rx_seq);
    hsz = (g_dev.version < 2) ? 8 : 16;

    switch (proto) {
    case MUX_PROTO_VERSION: {
        uint32_t major = 0, minor = 0;
        if (len >= hsz + (int)sizeof(struct version_header)) {
            const struct version_header *vh = (const struct version_header *)(buf + hsz);
            major = ntohl(vh->major);
            minor = ntohl(vh->minor);
        }
        logmsg("mux version reply %u.%u", major, minor);
        if (major != 1 && major != 2) { logmsg("unsupported mux version"); break; }
        g_dev.version = (int)major;
        if (g_dev.version >= 2) {
            unsigned char ctrl = 7;
            mux_send_packet_locked(MUX_PROTO_SETUP, &ctrl, 1, NULL, 0);
        }
        g_dev.state = 1;
        notify_listeners_attached();
        break;
    }
    case MUX_PROTO_CONTROL:
        logmsg("mux control payload: type=%u len=%d", len > hsz ? buf[hsz] : 0xffff, len - hsz);
        break;
    case MUX_PROTO_TCP:
        device_tcp_input_locked(buf, len);
        break;
    default:
        logmsg("mux unknown proto %u len=%d", proto, len);
        break;
    }
}

/* 收包：USB 是一个字节流（一次 bulk IN 可能含多帧拼接，也可能只是一帧的片段），
   必须先攒进流缓冲再按 header.length 切帧。调用者持有 g_lock */
static void mux_input_locked(const unsigned char *buf, int len)
{
    if (len <= 0) return;

    if (g_dev.pktlen + len > (int)sizeof(g_dev.pktbuf)) {
        logmsg("mux rx overflow: have=%d add=%d (drop)", g_dev.pktlen, len);
        g_dev.pktlen = 0;
        return;
    }
    memcpy(g_dev.pktbuf + g_dev.pktlen, buf, len);
    g_dev.pktlen += len;

    while (g_dev.pktlen >= 8) {
        const struct mux_header *mh = (const struct mux_header *)g_dev.pktbuf;
        uint32_t proto = ntohl(mh->protocol);
        uint32_t mlen = ntohl(mh->length);
        int hsz = (g_dev.version >= 2) ? 16 : 8;

        if (mlen < (uint32_t)hsz || mlen > (uint32_t)sizeof(g_dev.pktbuf)) {
            int nz = 0, first_nz = -1, last_nz = -1;
            int q;
            for (q = 0; q < g_dev.pktlen; q++) {
                if (g_dev.pktbuf[q]) { nz++; if (first_nz < 0) first_nz = q; last_nz = q; }
            }
            logmsg("mux rx bad header: proto=%u len=%u have=%d nz=%d first_nz=%d last_nz=%d head=%02x%02x%02x%02x%02x%02x%02x%02x %02x%02x%02x%02x%02x%02x%02x%02x",
                   proto, mlen, g_dev.pktlen, nz, first_nz, last_nz,
                   g_dev.pktbuf[0],g_dev.pktbuf[1],g_dev.pktbuf[2],g_dev.pktbuf[3],
                   g_dev.pktbuf[4],g_dev.pktbuf[5],g_dev.pktbuf[6],g_dev.pktbuf[7],
                   g_dev.pktbuf[8],g_dev.pktbuf[9],g_dev.pktbuf[10],g_dev.pktbuf[11],
                   g_dev.pktbuf[12],g_dev.pktbuf[13],g_dev.pktbuf[14],g_dev.pktbuf[15]);
            g_dev.pktlen = 0;
            return;
        }
        if (g_dev.pktlen < (int)mlen) break;   /* 帧未收全，等下一次 bulk IN */

        mux_handle_frame_locked(g_dev.pktbuf, (int)mlen, proto);
        if ((int)mlen < g_dev.pktlen) {
            memmove(g_dev.pktbuf, g_dev.pktbuf + mlen, g_dev.pktlen - (int)mlen);
        }
        g_dev.pktlen -= (int)mlen;
    }
}

static DWORD WINAPI dev_rx_thread(LPVOID p)
{
    int gen = (int)(intptr_t)p;
    unsigned char buf[USB_MRU];
    logmsg("rx thread start gen=%d ep_in=%02x", gen, g_dev.ep_in);
    while (g_run) {
        int got = 0, r;
        uint32_t cc = 0;
        int alive;
        EnterCriticalSection(&g_lock);
        alive = (g_dev.used && g_dev.gen == gen);
        LeaveCriticalSection(&g_lock);
        if (!alive) break;
        EnterCriticalSection(&g_usb);
        /* 超时太大会让 rx 线程长时间占着 g_usb，raw_pipe 发一帧要等 250ms
           （NORData 实测只有 ~140KB/s）。改 10ms 腾出锁；只有真正报错才打日志
           （0xffff0020 = 超时标记）。 */
        r = imag_bulk_in(g_dev.ep_in, buf, USB_MRU, 10, &got, &cc);
        LeaveCriticalSection(&g_usb);
        if (r != 0 || got <= 0) {
            if (cc != 0xffff0020u) logmsg("bulk_in %s cc=%08x got=%d", (r != 0) ? "err" : "zero", cc, got);
            continue;
        }
        logmsg("bulk_in got=%d cc=%08x", got, cc);
        EnterCriticalSection(&g_lock);
        if (g_dev.used && g_dev.gen == gen) mux_input_locked(buf, got);
        LeaveCriticalSection(&g_lock);
    }
    logmsg("rx thread exit gen=%d", gen);
    return 0;
}

/* 读字符串描述符 → ASCII（UTF-16LE 截断） */
static int read_string_ascii(int idx, char *out, int outsz)
{
    unsigned char buf[256];
    int r, i;
    char *p = out;
    out[0] = 0;
    if (!idx) return 0;
    memset(buf, 0, sizeof(buf));
    r = imag_ctrl_xfer(0x80, 0x06, (uint16_t)(0x0300 | (idx & 0xFF)), 0x0409, buf, 255, 2000, NULL);
    if (r < 2) return -1;
    for (i = 2; i + 1 < r && (p - out) < outsz - 1; i += 2) {
        uint16_t ch = (uint16_t)(buf[i] | (buf[i + 1] << 8));
        if (ch == 0) break;
        *p++ = (ch < 128) ? (char)ch : '?';
    }
    *p = 0;
    return 0;
}

static void mux_dev_stop(void)
{
    int i;
    uint32_t id = 0;
    SOCKET socks[16];
    int nsock = 0;

    EnterCriticalSection(&g_lock);
    if (!g_dev.used) { LeaveCriticalSection(&g_lock); return; }
    id = g_dev.id;
    g_dev.used = 0;
    if (g_mux_ev) ResetEvent(g_mux_ev);
    for (i = 0; i < 16; i++) {
        muxconn *c = &g_dev.conns[i];
        if (c->used) {
            if (c->sock != INVALID_SOCKET) socks[nsock++] = c->sock;
            if (c->pre) { free(c->pre); c->pre = NULL; }
            c->prelen = c->precap = 0;
            c->ready = 0;
            c->used = 0;
            c->state = CONN_DEAD;
        }
    }
    notify_listeners_detached(id);
    LeaveCriticalSection(&g_lock);

    for (i = 0; i < nsock; i++) shutdown(socks[i], SD_BOTH);
    logmsg("device removed (id=%u port=%d)", id, g_dev.port);
}

/* 在已寻址的端口上初始化 mux 设备。调用者持有 g_lock（可选，函数自身会加锁）。 */
static int mux_dev_start(int port, uint16_t pid, const unsigned char *dd)
{
    unsigned char cfg[512];
    int n, i, total, cfgval = 0;
    int ep_in = 0, ep_out = 0, mps_in = 0, mps_out = 0, found_mux = 0, cur_mux = 0;
    struct version_header vh;
    int r;

    EnterCriticalSection(&g_lock);
    memset(&g_dev, 0, sizeof(g_dev));
    g_dev.port = port;
    g_dev.pid = pid;
    g_dev.gen++;
    g_dev.version = 0;
    g_dev.next_sport = 1;
    g_dev.id = g_next_dev_id++;
    g_dev.ep_in = 0; g_dev.ep_out = 0;
    g_dev.pktlen = 0;
    read_string_ascii(dd[16], g_dev.serial, sizeof(g_dev.serial));
    LeaveCriticalSection(&g_lock);
    logmsg("mux dev start: port=%d pid=%04x serial=%s", port, pid, g_dev.serial);

    /* 遍历所有配置：iPhone 正常模式 config 1 常是 PTP，usb-mux 在另一套配置里
       （usbmuxd 的 set_valid_configuration 也是这么找的：从高到低按配置值遍历） */
    {
        int ncfg = dd[17];   /* bNumConfigurations */
        int ci;
        if (ncfg < 1 || ncfg > 8) ncfg = 1;
        found_mux = 0;
        for (ci = ncfg; ci >= 1 && !found_mux; ci--) {
            memset(cfg, 0, sizeof(cfg));
            EnterCriticalSection(&g_usb);
            n = imag_ctrl_xfer(0x80, 0x06, (uint16_t)(0x0200 | (ci - 1)), 0, cfg, sizeof(cfg), 2000, NULL);
            LeaveCriticalSection(&g_usb);
            if (n < 9) continue;
            total = cfg[2] | (cfg[3] << 8);
            if (total > n) total = n;
            cfgval = cfg[5];
            cur_mux = 0;
            ep_in = ep_out = 0; mps_in = mps_out = 0;
            i = 0;
            while (i + 2 <= total) {
                int blen = cfg[i], bt = cfg[i + 1];
                if (blen <= 0) break;
                if (bt == 4 && blen >= 9) {
                    cur_mux = (cfg[i + 5] == 0xff && cfg[i + 6] == 0xfe && cfg[i + 7] == 0x02) ? 1 : 0;
                } else if (bt == 5 && blen >= 7 && cur_mux) {
                    uint8_t addr = cfg[i + 2], attr = cfg[i + 3];
                    uint16_t mps = (uint16_t)((cfg[i + 4] | (cfg[i + 5] << 8)) & 0x7FF);
                    if ((attr & 3) == 2) {
                        if (addr & 0x80) { ep_in = addr; mps_in = mps; }
                        else { ep_out = addr; mps_out = mps; }
                    }
                }
                i += blen;
            }
            if (cur_mux && ep_in && ep_out) found_mux = 1;
            logmsg("cfg index=%d value=%d total=%d mux=%d ep_in=%02x(mps %d) ep_out=%02x(mps %d)",
                   ci - 1, cfgval, total, cur_mux, ep_in, mps_in, ep_out, mps_out);
        }
    }
    if (!found_mux || !ep_in || !ep_out) {
        logmsg("no usb-mux interface found (bNumConfigurations=%d)", dd[17]);
        return -1;
    }

    EnterCriticalSection(&g_usb);
    r = imag_ctrl_xfer(0x00, 0x09, (uint16_t)cfgval, 0, NULL, 0, 2000, NULL);
    logmsg("set_configuration(%d) -> %d", cfgval, r);
    r = imag_config_ep(ep_out, mps_out);
    logmsg("config_ep out %02x -> %d", ep_out, r);
    if (r == 0) {
        r = imag_config_ep(ep_in, mps_in);
        logmsg("config_ep in %02x -> %d", ep_in, r);
    }
    if (r != 0) {
        /* 槽状态可能不是 Addressed/Configured（比如别的工具用 BSR=1 只寻址到 Default）
           → 复位端口重新寻址一次，再重新 SET_CONFIGURATION + 配置端点。 */
        int stage = 0, pr;
        logmsg("config_ep failed; forcing re-address on port %d", port);
        pr = imag_port(port, 0x103, &stage);
        logmsg("force re-address -> %d stage=%d", pr, stage);
        if (pr == 0) {
            Sleep(80);
            r = imag_ctrl_xfer(0x00, 0x09, (uint16_t)cfgval, 0, NULL, 0, 2000, NULL);
            logmsg("set_configuration(%d) retry -> %d", cfgval, r);
            r = imag_config_ep(ep_out, mps_out);
            logmsg("config_ep out %02x retry -> %d", ep_out, r);
            if (r == 0) {
                r = imag_config_ep(ep_in, mps_in);
                logmsg("config_ep in %02x retry -> %d", ep_in, r);
            }
        }
    }
    LeaveCriticalSection(&g_usb);
    if (r != 0) return -1;

    EnterCriticalSection(&g_lock);
    g_dev.ep_in = ep_in; g_dev.ep_out = ep_out;
    g_dev.mps_in = mps_in; g_dev.mps_out = mps_out;
    g_dev.state = 0;   /* 等 version 回复 */
    g_dev.used = 1;
    if (!g_mux_ev) g_mux_ev = CreateEventA(NULL, TRUE, FALSE, "Local\\ImagXhciMuxActive");
    if (g_mux_ev) SetEvent(g_mux_ev);
    /* 发 version 请求（此时 version=0 → 8 字节头） */
    vh.major = htonl(2); vh.minor = htonl(0); vh.padding = 0;
    r = mux_send_packet_locked(MUX_PROTO_VERSION, &vh, sizeof(vh), NULL, 0);
    int gen = g_dev.gen;
    LeaveCriticalSection(&g_lock);
    logmsg("version request sent r=%d", r);
    if (r != 0) { mux_dev_stop(); return -1; }

    g_dev.thr = CreateThread(NULL, 0, dev_rx_thread, (LPVOID)(intptr_t)gen, 0, NULL);
    return 0;
}

/* 探测：找一台 mux 模式的设备并初始化 */
static int last_nonmux_pid = -1;
static ULONGLONG g_probe_after = 0;   /* 退避：DFU/恢复模式或正忙的设备别频繁打扰 EP0 */
static int probe_and_attach(void)
{
    IMAG_INFO info;
    uint32_t p;

    if (GetTickCount64() < g_probe_after) return -1;

    EnterCriticalSection(&g_usb);
    if (imag_info(&info) != 0 || info.MaxPorts == 0) { LeaveCriticalSection(&g_usb); return -1; }
    LeaveCriticalSection(&g_usb);

    for (p = 1; p <= info.MaxPorts; p++) {
        unsigned char dd[18];
        int n, stage = 0, pr, was_addressed = 0;
        uint16_t vid, pid;

        if (!(info.Connected & (1u << (p - 1)))) continue;
        EnterCriticalSection(&g_usb);
        /* mode 3 = 已寻址则跳过（不碰正在用的端口）；新设备/未寻址才会复位+寻址 */
        pr = imag_port((int)p, 3, &stage);
        if (pr == 0 && stage == 3) was_addressed = 1;
        if (pr != 0) {
            pr = imag_port((int)p, 0x103, &stage);   /* 强制重来一次 */
            if (pr != 0) { LeaveCriticalSection(&g_usb); continue; }
        }
        memset(dd, 0, sizeof(dd));
        n = imag_ctrl_xfer(0x80, 0x06, 0x0100, 0, dd, 18, 1500, NULL);
        if (n < 18 && !was_addressed) {
            /* 刚强行寻址还读不到 → 复位重来一次。
               已寻址的端口绝不复位：可能是 DFU/恢复模式设备正被 irecovery/xtest 使用。 */
            pr = imag_port((int)p, 0x103, &stage);
            if (pr == 0) {
                memset(dd, 0, sizeof(dd));
                n = imag_ctrl_xfer(0x80, 0x06, 0x0100, 0, dd, 18, 1500, NULL);
            }
        }
        LeaveCriticalSection(&g_usb);
        if (n < 18) {
            if (was_addressed) g_probe_after = GetTickCount64() + 1500;
            continue;
        }
        vid = (uint16_t)(dd[8] | (dd[9] << 8));
        pid = (uint16_t)(dd[10] | (dd[11] << 8));
        if (vid != 0x05ac) continue;
        if (!is_mux_pid(pid)) {
            if (last_nonmux_pid != (int)pid) {
                logmsg("port %u: Apple device pid=%04x%s; back off 15s", p, pid,
                       is_dfu_pid(pid) ? " (DFU/recovery)" : " not mux mode");
                last_nonmux_pid = (int)pid;
            }
            g_probe_after = GetTickCount64() + 15000;
            return -1;
        }
        last_nonmux_pid = -1;
        logmsg("found mux device on port %u pid=%04x", p, pid);
        if (mux_dev_start((int)p, pid, dd) == 0) return 0;
        return -1;
    }
    return -1;
}

static DWORD WINAPI dev_thread(LPVOID p)
{
    (void)p;
    logmsg("dev thread start");
    while (g_run) {
        int used;
        Sleep(400);
        EnterCriticalSection(&g_lock);
        used = g_dev.used;
        LeaveCriticalSection(&g_lock);
        if (used) {
            unsigned char dd[18];
            int n, ok = 0;
            uint16_t pid;
            EnterCriticalSection(&g_usb);
            memset(dd, 0, sizeof(dd));
            n = imag_ctrl_xfer(0x80, 0x06, 0x0100, 0, dd, 18, 1000, NULL);
            LeaveCriticalSection(&g_usb);
            if (n == 18) {
                pid = (uint16_t)(dd[10] | (dd[11] << 8));
                if ((dd[8] | (dd[9] << 8)) == 0x5ac && pid == g_dev.pid) ok = 1;
            }
            if (!ok) mux_dev_stop();
        } else {
            probe_and_attach();
        }
    }
    return 0;
}

/* ---------------- 客户端连接处理 ---------------- */

/* 连接成功后：把客户端 socket 的字节流按 TCP 帧发到设备。返回后连接已释放。 */
static void raw_pipe(SOCKET s, int ci)
{
    static unsigned char buf[49152];
    for (;;) {
        uint32_t sendable, sent;
        int st;
        int n, want;

        EnterCriticalSection(&g_lock);
        {
            muxconn *c = &g_dev.conns[ci];
            st = c->used ? c->state : CONN_DEAD;
            sent = c->tx_seq - c->rx_ack;
            sendable = (c->rx_win > sent) ? (c->rx_win - sent) : 0;
            if (sendable > c->max_payload) sendable = c->max_payload;
        }
        LeaveCriticalSection(&g_lock);
        if (st != CONN_CONNECTED) break;
        if (sendable == 0) { Sleep(1); continue; }

        want = (sendable > sizeof(buf)) ? (int)sizeof(buf) : (int)sendable;
        n = recv(s, (char *)buf, want, 0);
        if (n <= 0) break;

        EnterCriticalSection(&g_lock);
        {
            muxconn *c = &g_dev.conns[ci];
            if (c->used && c->state == CONN_CONNECTED) {
                if (send_tcp_locked(c, TH_ACK, buf, n) == 0)
                    c->tx_seq += (uint32_t)n;
                else c->state = CONN_DEAD;
            }
        }
        LeaveCriticalSection(&g_lock);
    }

    EnterCriticalSection(&g_lock);
    {
        muxconn *c = &g_dev.conns[ci];
        if (c->used) {
            if (c->state == CONN_CONNECTED) send_tcp_locked(c, TH_RST, NULL, 0);
            if (c->pre) { free(c->pre); c->pre = NULL; }
            c->prelen = c->precap = 0;
            c->ready = 0;
            c->used = 0;
            c->state = CONN_DEAD;
        }
    }
    LeaveCriticalSection(&g_lock);
}

/* 返回：>=0 = conn index（已切成 raw pipe）；-2 = 继续命令循环；-1 = 断开 */
static int handle_connect(SOCKET s, uint32_t tag, uint32_t devid, uint16_t port, int plist_mode)
{
    int ci, st = 0, wait;
    muxconn *c;

    EnterCriticalSection(&g_lock);
    if (!g_dev.used || g_dev.state != 1 || g_dev.id != devid) {
        LeaveCriticalSection(&g_lock);
        logmsg("connect: bad dev id=%u (have %u used=%d state=%d)", devid, g_dev.id, g_dev.used, g_dev.state);
        send_result(s, tag, RESULT_BADDEV, plist_mode);
        return -2;
    }
    ci = conn_alloc_locked(s, port);
    if (ci < 0) {
        LeaveCriticalSection(&g_lock);
        send_result(s, tag, RESULT_CONNREFUSED, plist_mode);
        return -2;
    }
    c = &g_dev.conns[ci];
    logmsg("connect dev=%u port=%u -> sport=%u", devid, port, c->sport);
    if (send_tcp_locked(c, TH_SYN, NULL, 0) != 0) {
        c->used = 0;
        LeaveCriticalSection(&g_lock);
        send_result(s, tag, RESULT_CONNREFUSED, plist_mode);
        return -2;
    }
    LeaveCriticalSection(&g_lock);

    for (wait = 0; wait < 5000; wait += 5) {
        Sleep(5);
        EnterCriticalSection(&g_lock);
        st = g_dev.conns[ci].state;
        LeaveCriticalSection(&g_lock);
        if (st != CONN_CONNECTING) break;
    }
    if (st == CONN_CONNECTED) {
        unsigned char *pre = NULL;
        uint32_t prelen = 0;
        send_result(s, tag, RESULT_OK, plist_mode);
        /* RESULT_OK 已发出：把 ready 之前设备推来的字节（ASR Initiate 等）补写到客户端，
           此后设备数据由 rx 线程直接写 socket。 */
        EnterCriticalSection(&g_lock);
        if (g_dev.conns[ci].used) {
            g_dev.conns[ci].ready = 1;
            pre = g_dev.conns[ci].pre;
            prelen = g_dev.conns[ci].prelen;
            g_dev.conns[ci].pre = NULL;
            g_dev.conns[ci].prelen = 0;
            g_dev.conns[ci].precap = 0;
        }
        LeaveCriticalSection(&g_lock);
        if (pre) {
            if (prelen && send_all(s, pre, (int)prelen) != 0) {
                EnterCriticalSection(&g_lock);
                g_dev.conns[ci].state = CONN_DEAD;
                LeaveCriticalSection(&g_lock);
                shutdown(s, SD_BOTH);
            }
            free(pre);
        }
        return ci;
    }
    EnterCriticalSection(&g_lock);
    if (g_dev.conns[ci].used && g_dev.conns[ci].state == CONN_CONNECTING) {
        send_tcp_locked(&g_dev.conns[ci], TH_RST, NULL, 0);
    }
    if (g_dev.conns[ci].pre) { free(g_dev.conns[ci].pre); g_dev.conns[ci].pre = NULL; }
    g_dev.conns[ci].prelen = g_dev.conns[ci].precap = 0;
    g_dev.conns[ci].ready = 0;
    g_dev.conns[ci].used = 0;
    g_dev.conns[ci].state = CONN_DEAD;
    LeaveCriticalSection(&g_lock);
    logmsg("connect failed (state=%d)", st);
    send_result(s, tag, RESULT_CONNREFUSED, plist_mode);
    return -2;
}

static int add_listener(SOCKET s)
{
    int i;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < 8; i++) if (g_listeners[i] == INVALID_SOCKET) break;
    if (i < 8) {
        g_listeners[i] = s;
        /* 给已有设备发 Attached */
        if (g_dev.used && g_dev.state == 1) {
            plist_t d = make_attached_plist_locked();
            send_plist(s, 0, d);
            plist_free(d);
        }
    }
    LeaveCriticalSection(&g_lock);
    return (i < 8) ? 0 : -1;
}

static void remove_listener(SOCKET s)
{
    int i;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < 8; i++) if (g_listeners[i] == s) g_listeners[i] = INVALID_SOCKET;
    LeaveCriticalSection(&g_lock);
}

/* 返回：1 = 已进入 raw pipe（conn index 存 *pci），0 = 继续命令循环，-1 = 断开，2 = 变成 listener */
static int handle_plist(SOCKET s, uint32_t tag, const char *xml, uint32_t xlen, int *pci, int *plist_mode)
{
    plist_t dict = NULL, node;
    char *msg = NULL;
    int rc = -1;

    *plist_mode = 1;
    if (plist_from_xml(xml, xlen, &dict) != PLIST_ERR_SUCCESS || !dict) {
        logmsg("plist parse failed");
        return -1;
    }
    node = plist_dict_get_item(dict, "MessageType");
    if (node && plist_get_node_type(node) == PLIST_STRING) plist_get_string_val(node, &msg);
    if (!msg) { plist_free(dict); return -1; }
    logmsg("plist request: %s (tag=%u)", msg, tag);

    if (!strcmp(msg, "ListDevices")) {
        send_device_list(s, tag);
        rc = 0;
    } else if (!strcmp(msg, "Listen")) {
        send_result(s, tag, RESULT_OK, 1);
        rc = add_listener(s) == 0 ? 2 : -1;
    } else if (!strcmp(msg, "Connect")) {
        uint64_t devid = 0, portnum = 0;
        node = plist_dict_get_item(dict, "DeviceID");
        if (node) plist_get_uint_val(node, &devid);
        node = plist_dict_get_item(dict, "PortNumber");
        if (node) plist_get_uint_val(node, &portnum);
        rc = handle_connect(s, tag, (uint32_t)devid, (uint16_t)ntohs((uint16_t)portnum), 1);
        if (rc >= 0) { *pci = rc; rc = 1; }
        else if (rc == -2) rc = 0;
    } else if (!strcmp(msg, "ReadBUID")) {
        plist_t d = plist_new_dict();
        plist_dict_set_item(d, "BUID", plist_new_string("00000000-0000-0000-0000-000000000000"));
        send_plist(s, tag, d);
        plist_free(d);
        rc = 0;
    } else if (!strcmp(msg, "ReadPairRecord")) {
        char *rid = NULL;
        node = plist_dict_get_item(dict, "PairRecordID");
        if (node && plist_get_node_type(node) == PLIST_STRING) plist_get_string_val(node, &rid);
        EnterCriticalSection(&g_lock);
        {
            plist_t rec = (rid && g_pairs) ? plist_dict_get_item(g_pairs, rid) : NULL;
            if (rec && plist_get_node_type(rec) == PLIST_DATA) {
                plist_t d = plist_new_dict();
                plist_dict_set_item(d, "PairRecordData", plist_copy(rec));
                send_plist(s, tag, d);    /* 注意：不带 MessageType，libusbmuxd 以此识别为数据应答 */
                plist_free(d);
            } else {
                send_result(s, tag, 2 /* -ENOENT */, 1);
            }
        }
        LeaveCriticalSection(&g_lock);
        if (rid) free(rid);
        rc = 0;
    } else if (!strcmp(msg, "SavePairRecord")) {
        char *rid = NULL;
        plist_t rdata = NULL;
        node = plist_dict_get_item(dict, "PairRecordID");
        if (node && plist_get_node_type(node) == PLIST_STRING) plist_get_string_val(node, &rid);
        rdata = plist_dict_get_item(dict, "PairRecordData");
        if (rid && rdata && plist_get_node_type(rdata) == PLIST_DATA) {
            EnterCriticalSection(&g_lock);
            if (!g_pairs) g_pairs = plist_new_dict();
            plist_dict_set_item(g_pairs, rid, plist_copy(rdata));
            pairs_save();
            LeaveCriticalSection(&g_lock);
            logmsg("pair record saved: %s", rid);
            send_result(s, tag, RESULT_OK, 1);
        } else {
            send_result(s, tag, RESULT_BADCOMMAND, 1);
        }
        if (rid) free(rid);
        rc = 0;
    } else if (!strcmp(msg, "DeletePairRecord")) {
        char *rid = NULL;
        node = plist_dict_get_item(dict, "PairRecordID");
        if (node && plist_get_node_type(node) == PLIST_STRING) plist_get_string_val(node, &rid);
        if (rid) {
            EnterCriticalSection(&g_lock);
            if (g_pairs) {
                plist_dict_remove_item(g_pairs, rid);
                pairs_save();
            }
            LeaveCriticalSection(&g_lock);
            free(rid);
        }
        send_result(s, tag, RESULT_OK, 1);
        rc = 0;
    } else {
        logmsg("unknown plist request: %s", msg);
        send_result(s, tag, RESULT_BADCOMMAND, 1);
        rc = 0;
    }
    free(msg);
    plist_free(dict);
    return rc;
}

static DWORD WINAPI client_thread(LPVOID param)
{
    SOCKET s = (SOCKET)(uintptr_t)param;
    DWORD sndtimeo = 5000;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&sndtimeo, sizeof(sndtimeo));
    /* 关闭 Nagle，小包（plist）低延迟 */
    { int one = 1; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one)); }

    for (;;) {
        struct usbmuxd_header hdr;
        uint32_t plen;
        char *payload = NULL;
        int plist_mode = 0;
        int r;

        if (recv_all(s, &hdr, 16) != 0) { logmsg("client recv header: closed"); break; }
        if (hdr.length < 16 || hdr.length > 8 * 1024 * 1024) { logmsg("bad hdr.length=%u", hdr.length); break; }
        plen = hdr.length - 16;
        if (plen) {
            payload = (char *)malloc(plen + 1);
            if (!payload) break;
            if (recv_all(s, payload, (int)plen) != 0) { free(payload); break; }
            payload[plen] = 0;
        }
        logmsg("client hdr: len=%u ver=%u msg=%u tag=%u", hdr.length, hdr.version, hdr.message, hdr.tag);
        if (hdr.version != 0 && hdr.version != 1) {
            send_result(s, hdr.tag, RESULT_BADVERSION, 1);
            free(payload);
            continue;
        }
        if (hdr.message == MESSAGE_PLIST) {
            int ci = 0;
            r = handle_plist(s, hdr.tag, payload ? payload : "", plen, &ci, &plist_mode);
            free(payload);
            if (r == 1) { raw_pipe(s, ci); break; }
            if (r == 2) {
                /* listener：挂着直到客户端关闭 */
                char tmp;
                while (recv(s, &tmp, 1, 0) > 0) { }
                remove_listener(s);
                break;
            }
            if (r < 0) break;
        } else if (hdr.message == MESSAGE_CONNECT) {
            uint32_t devid; uint16_t port;
            if (plen < 8) { free(payload); break; }
            memcpy(&devid, payload, 4);
            memcpy(&port, payload + 4, 2);
            port = ntohs(port);
            r = handle_connect(s, hdr.tag, devid, port, 0);
            free(payload);
            if (r >= 0) { raw_pipe(s, r); break; }
            if (r == -1) break;
        } else if (hdr.message == MESSAGE_LISTEN) {
            send_result(s, hdr.tag, RESULT_OK, 0);
            free(payload);
            if (add_listener(s) != 0) break;
            {
                char tmp;
                while (recv(s, &tmp, 1, 0) > 0) { }
            }
            remove_listener(s);
            break;
        } else {
            logmsg("unknown message %u", hdr.message);
            send_result(s, hdr.tag, RESULT_BADCOMMAND, 0);
            free(payload);
        }
    }
    closesocket(s);
    return 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    struct sockaddr_in addr;
    int i;
    int port = 27016;
    const char *penv;

    penv = getenv("USBMUXD_LITE_PORT");
    if (penv && atoi(penv) > 0) port = atoi(penv);
    if (argc > 1 && atoi(argv[1]) > 0) port = atoi(argv[1]);

    InitializeCriticalSection(&g_usb);
    InitializeCriticalSection(&g_lock);
    InitializeCriticalSection(&g_loglock);
    g_logf = fopen("usbmuxd_lite.log", "a");
    for (i = 0; i < 8; i++) g_listeners[i] = INVALID_SOCKET;
    pairs_load();

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { fprintf(stderr, "WSAStartup failed\n"); return 1; }
    if (imag_open() != 0) {
        logmsg("open \\\\.\\ImagXhci failed err=%lu", GetLastError());
        return 1;
    }
    logmsg("usbmuxd-lite start (pid=%lu)", GetCurrentProcessId());

    g_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_listen == INVALID_SOCKET) { logmsg("socket failed"); return 1; }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((u_short)port);
    if (bind(g_listen, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        logmsg("bind 127.0.0.1:%d failed err=%d", port, WSAGetLastError());
        return 1;
    }
    if (listen(g_listen, 8) != 0) { logmsg("listen failed"); return 1; }
    logmsg("listening on 127.0.0.1:%d", port);

    CreateThread(NULL, 0, dev_thread, NULL, 0, NULL);

    for (;;) {
        SOCKET s = accept(g_listen, NULL, NULL);
        if (s == INVALID_SOCKET) { Sleep(10); continue; }
        logmsg("client connected");
        CreateThread(NULL, 0, client_thread, (LPVOID)(uintptr_t)s, 0, NULL);
    }
    return 0;
}
