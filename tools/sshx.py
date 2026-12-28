#!/usr/bin/env python3
"""Run a shell command on a jailbroken device through usbmuxd_lite (dropbear on port 44).

Usage: python sshx.py [--mux 127.0.0.1:27016] [--dev N] [--port 44] [--user root] [--pass alpine] "cmd1" "cmd2" ...
Needs paramiko (pip).  Device must be in the checkra1n jailbreak state (dropbear on port 44).
"""
import socket
import struct
import sys
import time
import plistlib
import paramiko


def recvn(s, n):
    b = b''
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise EOFError
        b += d
    return b


def mux_list(host, port):
    s = socket.create_connection((host, port), timeout=5)
    xml = plistlib.dumps({'MessageType': 'ListDevices'})
    s.sendall(struct.pack('<IIII', 16 + len(xml), 1, 8, 1) + xml)
    hdr = recvn(s, 16)
    ln, _, _, _ = struct.unpack('<IIII', hdr)
    body = recvn(s, ln - 16)
    s.close()
    return plistlib.loads(body).get('DeviceList') or []


def mux_connect(host, port, devid, devport):
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(30)
    pnum = struct.unpack('<H', struct.pack('>H', devport))[0]
    xml = plistlib.dumps({'MessageType': 'Connect', 'DeviceID': devid, 'PortNumber': pnum})
    s.sendall(struct.pack('<IIII', 16 + len(xml), 1, 8, 1) + xml)
    hdr = recvn(s, 16)
    ln, _, _, _ = struct.unpack('<IIII', hdr)
    body = recvn(s, ln - 16)
    r = plistlib.loads(body)
    if r.get('Number') != 0:
        s.close()
        return None
    return s


def main():
    args = sys.argv[1:]
    mux_host, mux_port = '127.0.0.1', 27016
    devid = None
    devport = 44
    user, password = 'root', 'alpine'
    cmds = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == '--mux':
            i += 1
            h, p = args[i].rsplit(':', 1)
            mux_host, mux_port = h, int(p)
        elif a == '--dev':
            i += 1
            devid = int(args[i])
        elif a == '--port':
            i += 1
            devport = int(args[i])
        elif a == '--user':
            i += 1
            user = args[i]
        elif a == '--pass':
            i += 1
            password = args[i]
        else:
            cmds.append(a)
        i += 1
    if not cmds:
        print(__doc__)
        return 1

    if devid is None:
        devs = mux_list(mux_host, mux_port)
        if not devs:
            print('no usbmux device')
            return 2
        devid = int(devs[0]['DeviceID'])

    last = None
    for attempt in range(5):
        s = mux_connect(mux_host, mux_port, devid, devport)
        if s is None:
            time.sleep(0.5)
            continue
        try:
            t = paramiko.Transport(s)
            t.banner_timeout = 30
            t.handshake_timeout = 40
            t.connect(username=user, password=password)
            ch = t.open_session()
            ch.exec_command('; '.join(cmds))
            out = b''
            deadline = time.time() + 20
            while time.time() < deadline:
                if ch.recv_ready():
                    out += ch.recv(65536)
                elif ch.exit_status_ready():
                    break
                else:
                    time.sleep(0.1)
            while ch.recv_ready():
                out += ch.recv(65536)
            sys.stdout.write(out.decode('utf-8', 'replace'))
            t.close()
            return 0
        except Exception as e:
            last = e
            time.sleep(1)
    print('ssh failed:', last)
    return 3


if __name__ == '__main__':
    sys.exit(main())
