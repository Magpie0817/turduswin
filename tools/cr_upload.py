#!/usr/bin/env python3
"""Upload checkra1n.dmg bootstrap to a device in the checkra1n ramdisk stage.

Device side (checkra1nd / stage4entry) listens on 127.0.0.1:1337 inside the
device and, when a host connects (via usbmux port forward), sends:
    1 byte  'B' (0x42)
    8 bytes ECID (little endian)
then reads the bootstrap dmg stream until EOF and validates its signature.

We talk to usbmuxd_lite (plist protocol on 127.0.0.1:<port>) and ask it to
Connect to device port 1337.  After the Result OK, the socket becomes a raw
pipe to the device connection.
"""
import socket
import struct
import sys
import time
import plistlib


def recvn(s, n):
    buf = b''
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise EOFError('closed (got %d/%d bytes)' % (len(buf), n))
        buf += d
    return buf


def send_plist(s, tag, obj):
    xml = plistlib.dumps(obj)
    hdr = struct.pack('<IIII', 16 + len(xml), 1, 8, tag)
    s.sendall(hdr + xml)


def recv_plist(s):
    hdr = recvn(s, 16)
    ln, ver, msg, tag = struct.unpack('<IIII', hdr)
    body = recvn(s, ln - 16) if ln > 16 else b''
    try:
        return plistlib.loads(body)
    except Exception:
        return {'_raw': body}


def mux_call(host, port, req, timeout=10):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    send_plist(s, 1, req)
    r = recv_plist(s)
    return s, r


def get_device(host, port):
    s, r = mux_call(host, port, {'MessageType': 'ListDevices'})
    s.close()
    devs = r.get('DeviceList') or []
    if devs:
        return int(devs[0]['DeviceID'])
    return None


def connect_port(host, port, devid, device_port, timeout=10):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    # PortNumber is expected in network byte order (libusbmuxd convention)
    pnum = struct.unpack('<H', struct.pack('>H', device_port))[0]
    send_plist(s, 2, {'MessageType': 'Connect', 'DeviceID': devid, 'PortNumber': pnum})
    r = recv_plist(s)
    if r.get('MessageType') == 'Result' and r.get('Number') == 0:
        return s
    s.close()
    return None


def main():
    host = '127.0.0.1'
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 27016
    dmf = sys.argv[2] if len(sys.argv) > 2 else 'checkra1n.dmg'
    wait = int(sys.argv[3]) if len(sys.argv) > 3 else 120

    data = open(dmf, 'rb').read()
    print('bootstrap: %s (%d bytes)' % (dmf, len(data)))

    t0 = time.time()
    devid = None
    while time.time() - t0 < wait:
        try:
            devid = get_device(host, port)
        except Exception as e:
            devid = None
        if devid is not None:
            print('[%5.1fs] usbmux device id=%s' % (time.time() - t0, devid))
            break
        time.sleep(0.5)
    if devid is None:
        print('no usbmux device appeared within %ds' % wait)
        return 1

    conn = None
    while time.time() - t0 < wait:
        try:
            conn = connect_port(host, port, devid, 1337)
        except Exception:
            conn = None
        if conn:
            print('[%5.1fs] connected to device port 1337' % (time.time() - t0))
            break
        time.sleep(0.5)
    if not conn:
        print('could not connect to device 1337')
        return 1

    conn.settimeout(15)
    try:
        b = recvn(conn, 1)
    except Exception as e:
        print('read banner failed:', e)
        return 1
    ecid = recvn(conn, 8)
    print('[%5.1fs] banner=%r ecid=0x%x' % (time.time() - t0, b, int.from_bytes(ecid, 'little', signed=False)))

    sent = 0
    chunk = 32768
    try:
        while sent < len(data):
            n = conn.send(data[sent:sent + chunk])
            if n <= 0:
                break
            sent += n
            if sent % (256 * 1024) < chunk or sent == len(data):
                print('[%5.1fs] sent %d/%d' % (time.time() - t0, sent, len(data)))
        conn.shutdown(socket.SHUT_WR)
        print('[%5.1fs] upload complete (%d bytes), waiting for device...' % (time.time() - t0, sent))
        conn.settimeout(60)
        try:
            rest = conn.recv(64)
            print('device said:', rest)
        except Exception as e:
            print('recv after upload:', e)
    finally:
        conn.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
