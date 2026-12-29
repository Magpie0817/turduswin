#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
imagxhci × turduswin 控制台自动化菜单 (A10 家族)

功能：
  安装/卸载/查看 imagxhci 驱动
  Pwn DFU
  无 SHSH 降级（tethered，输入版本自动下载 IPSW，恢复并保存引导文件）
  有 SHSH 降级（untether，提供 .shsh2 + 目标版本/IPSW）
  有线引导开机 / 有线引导越狱（自动找 iBoot 与对应 SEP 文件）
所有外部工具输出实时原样打印，并写入 logs/ 下的日志文件。

只用 Python 标准库（3.8+）。修改 2026-12-29（imagxhci）。
"""
import ctypes
import gzip
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
TOOLS = BASE
LOGS = BASE / "logs"
IPSW_DIR = BASE / "ipsw"
BOOTS_DIR = BASE / "boots"
CACHE_IMAGE4 = BASE / "cache" / "image4"
# A10 (T8010 / CPID 0x8010) family.  Other SoCs (A10X etc.) are not supported
# by the imagxhci pwn module (CPID:8010 only).
A10_DEVICES = [
    ("iPhone9,1", "iPhone 7 (Global)"),
    ("iPhone9,3", "iPhone 7 (GSM)"),
    ("iPhone9,2", "iPhone 7 Plus (Global)"),
    ("iPhone9,4", "iPhone 7 Plus (GSM)"),
    ("iPod9,1",  "iPod touch 7"),
    ("iPad7,5",  "iPad 6 (WiFi)"),
    ("iPad7,6",  "iPad 6 (Cellular)"),
]
CONFIG_PATH = BASE / "config.json"
DEVICE_ID = "iPhone9,1"
DEVICE_NAME = "iPhone 7 (Global) [iPhone9,1]"
IPSW_API = "https://api.ipsw.me/v4/device/{id}?type=ipsw"
UA = "imagxhci-menu/1.0"

EXE_SETUP = TOOLS / "imagxhci-setup.exe"
EXE_RA1N = TOOLS / "turdusra1n.exe"
EXE_MERULA = TOOLS / "turdus_merula.exe"
EXE_XTEST = TOOLS / "xtest.exe"

IS_WIN = os.name == "nt"


def device_label(dev_id):
    for did, name in A10_DEVICES:
        if did == dev_id:
            return f"{name} [{did}]"
    return dev_id


def set_device(dev_id):
    global DEVICE_ID, DEVICE_NAME
    DEVICE_ID = dev_id
    DEVICE_NAME = device_label(dev_id)


def load_config():
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            did = cfg.get("device")
            if any(did == d for d, _ in A10_DEVICES):
                set_device(did)
                return cfg
        except Exception:
            pass
    return {}


def save_config():
    try:
        cfg = {}
        if CONFIG_PATH.exists():
            try:
                cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            except Exception:
                cfg = {}
        cfg["device"] = DEVICE_ID
        CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass


def select_device_interactive(first_run=False):
    if first_run:
        print("\n首次运行：请选择设备型号（A10 家族，CPID 0x8010）")
    else:
        print("\n=== 切换设备型号（A10 家族，CPID 0x8010） ===")
    for i, (did, name) in enumerate(A10_DEVICES, 1):
        cur = "  <- 当前" if did == DEVICE_ID else ""
        print(f"  [{i}] {name:26} {did}{cur}")
    while True:
        try:
            sel = input(f"选择编号 [回车保持 {DEVICE_ID}]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not sel:
            save_config()
            return
        if sel.isdigit() and 1 <= int(sel) <= len(A10_DEVICES):
            set_device(A10_DEVICES[int(sel) - 1][0])
            save_config()
            print(f"[*] 已选择设备: {DEVICE_NAME}")
            return
        print("输入无效，请输入 1-%d" % len(A10_DEVICES))


def init_console():
    if IS_WIN:
        try:
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    try:
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    except Exception:
        pass


def hr(ch="-"): 
    print(ch * 64)


def now_name():
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def require_exe(path):
    if not path.exists():
        raise RuntimeError(f"缺少文件: {path}（请把整个包解压到同一目录运行）")
    return str(path)


def run_logged(cmd, log_prefix="run", cwd=None, env_extra=None):
    """Run a command, stream raw combined output to console + log file."""
    LOGS.mkdir(exist_ok=True)
    log_path = LOGS / f"{log_prefix}_{now_name()}.log"
    print(f"\n>>> {' '.join(str(c) for c in cmd)}")
    print(f">>> 日志: {log_path}\n")
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        p = subprocess.Popen(
            [str(c) for c in cmd],
            cwd=str(cwd or BASE),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            env=env,
        )
    except Exception as e:
        print(f"[无法启动] {e}")
        return 127, log_path

    out = getattr(sys.stdout, "buffer", None)
    with open(log_path, "wb") as lf:
        while True:
            chunk = p.stdout.read(4096)
            if not chunk:
                break
            try:
                if out is not None:
                    out.write(chunk)
                    out.flush()
                else:
                    text = chunk.decode("utf-8", "replace")
                    sys.stdout.write(text)
                    sys.stdout.flush()
            except Exception:
                pass
            lf.write(chunk)
            lf.flush()
    rc = p.wait()
    print(f"\n<<< 退出码 {rc}（日志已保存: {log_path}）")
    return rc, log_path


def pause(msg="按回车返回菜单..."):
    try:
        input("\n" + msg)
    except (EOFError, KeyboardInterrupt):
        print()


# --------------------------------------------------------------------------
# IPSW 列表 / 下载
# --------------------------------------------------------------------------

def load_firmwares(force=False):
    cache = IPSW_DIR / f"firmwares_{DEVICE_ID}.json"
    if cache.exists() and not force:
        try:
            data = json.loads(cache.read_text(encoding="utf-8"))
            if data.get("firmwares"):
                return data
        except Exception:
            pass
    IPSW_DIR.mkdir(exist_ok=True)
    url = IPSW_API.format(id=DEVICE_ID)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    print(f"[*] 获取 {DEVICE_NAME} 固件列表: {url}")
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.loads(r.read().decode("utf-8"))
    cache.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return data


def find_firmware(version=None, build=None):
    data = load_firmwares()
    fws = data.get("firmwares", [])
    for f in fws:
        if build and f.get("buildid", "").lower() == build.lower():
            return f
        if version is not None and f.get("version") == version and not build:
            return f
    return None


def print_version_choices(prefix=None, limit=None, numbered=False):
    try:
        fws = load_firmwares().get("firmwares", [])
    except Exception as e:
        print(f"[!] 获取固件列表失败: {e}")
        return []
    listed = []
    print(f"可用版本（{DEVICE_NAME}）：")
    for f in fws:
        v = f.get("version", "")
        if prefix and not v.startswith(prefix):
            continue
        listed.append(f)
        mark = "  [签名中]" if f.get("signed") else ""
        idx = f"[{len(listed):3}] " if numbered else "  "
        print(f"{idx}{v:8} {f.get('buildid',''):8}{mark}")
        if limit and len(listed) >= limit:
            print("  ...")
            break
    if not listed:
        print("  (无匹配版本)")
    return listed


def extract_version_from_name(name):
    # iPhone_7_10.3.3_14G60_Restore.ipsw / iPhone_4.7_P3_12.0_16A366_Restore.ipsw
    m = re.search(r"_(\d+\.\d+(?:\.\d+)?)_(\d{2}[A-Z][0-9A-Za-z]+)_Restore\.ipsw$", name)
    if m:
        return m.group(1)
    m = re.search(r"_(\d+\.\d+(?:\.\d+)?)_(\d{2}[A-Z][0-9A-Za-z]+)(?:[_.]|$)", name)
    if m:
        return m.group(1)
    # fallback: last semantic-looking version before a build id
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", name)
    return m.group(1) if m else None


def extract_build_from_name(name):
    m = re.search(r"_(\d{2}[A-Z][0-9A-Za-z]+)(?:_Restore\.ipsw|[_.]|$)", name)
    return m.group(1) if m else None


def pick_version_interactive(title="目标版本", default_text=None):
    """List all firmwares for the selected device and let the user choose a
    version (by index / exact version / prefix / build / local IPSW / URL).
    Returns (version, build, ipsw_path, fw) or None if cancelled."""
    listed = []
    try:
        listed = print_version_choices(numbered=True)
    except Exception as e:
        print(f"[!] 获取在线固件列表失败: {e}")
        print("    仍可直接输入版本号、本地 .ipsw 路径或 URL")
    while True:
        hint = f" [回车 {default_text}]" if default_text else ""
        try:
            v = input(f"{title}（编号/版本号/路径/URL，list 重新列出）{hint}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        v = v.strip().strip('"').strip("'")
        if not v:
            if default_text:
                v = default_text
            else:
                print_version_choices(numbered=True)
                continue
        if v.lower() == "list":
            print_version_choices(numbered=True)
            continue
        if v.isdigit() and listed and 1 <= int(v) <= len(listed):
            v = listed[int(v) - 1].get("version")
        try:
            info = resolve_firmware_interactive(v)
        except Exception as e:
            print(f"[!] 获取/下载失败: {e}")
            continue
        if info:
            return info


def resolve_firmware_interactive(version_or_path):
    """Resolve user input to (version, build, local_ipsw_path, url_info)."""
    text = version_or_path.strip().strip('"').strip("'")
    if not text:
        return None
    # local file
    p = Path(text)
    if p.exists() and p.is_file():
        ver = extract_version_from_name(p.name)
        build = extract_build_from_name(p.name)
        fw = None
        try:
            fw = find_firmware(version=ver) if ver else None
        except Exception:
            pass
        if ver and not build and fw:
            build = fw.get("buildid")
        print(f"[*] 使用本地 IPSW: {p}  (版本 {ver or '?'}, build {build or '?'})")
        return ver, build, p, None
    # URL
    if text.lower().startswith("http://") or text.lower().startswith("https://"):
        name = os.path.basename(urllib.parse.urlparse(text).path) or "download.ipsw"
        dest = IPSW_DIR / name
        IPSW_DIR.mkdir(exist_ok=True)
        print(f"[*] 将下载自定义 URL: {text}")
        download_url(text, dest)
        ver = extract_version_from_name(dest.name)
        build = extract_build_from_name(dest.name)
        return ver, build, dest, {"url": text}
    # version number
    fw = find_firmware(version=text)
    if not fw:
        # prefix hint or build id
        try:
            fws = load_firmwares().get("firmwares", [])
        except Exception as e:
            print(f"[!] 无法联网获取固件列表: {e}")
            return None
        matches = [f for f in fws if f.get("version", "").startswith(text) or f.get("buildid", "").lower() == text.lower()]
        if len(matches) == 1:
            fw = matches[0]
        elif matches:
            print(f"版本 '{text}' 对应多个构建，请指定完整版本号：")
            for f in matches[:15]:
                print(f"  {f.get('version')} ({f.get('buildid')})")
            return None
        else:
            print(f"[!] 找不到版本 '{text}'。可输入 list 查看可用版本。")
            return None
    version = fw.get("version")
    build = fw.get("buildid")
    url = fw.get("url")
    safe = url.rsplit("/", 1)[-1] if url else f"{DEVICE_ID}_{version}_{build}_Restore.ipsw"
    dest = IPSW_DIR / safe
    IPSW_DIR.mkdir(exist_ok=True)
    if dest.exists() and dest.stat().st_size > 100_000_000:
        print(f"[*] 已存在 IPSW: {dest} ({dest.stat().st_size/1048576:.1f} MB)，跳过下载")
        return version, build, dest, fw
    print(f"[*] 目标版本 {version} ({build})")
    print(f"[*] IPSW URL: {url}")
    download_url(url, dest)
    return version, build, dest, fw


def valid_ipsw_file(path):
    if not path.exists() or path.stat().st_size < 100_000_000:
        return False
    try:
        with zipfile.ZipFile(path) as z:
            return any(n.startswith("BuildManifest.plist") for n in z.namelist())
    except Exception:
        return False


def download_url(url, dest):
    part = dest.with_name(dest.name + ".part")
    existing = part.stat().st_size if part.exists() else 0
    headers = {"User-Agent": "curl/8.0"}
    if existing > 0:
        headers["Range"] = f"bytes={existing}-"
    print(f"[*] 下载到 {dest}")
    if existing > 0:
        print(f"    从断点继续: {existing/1048576:.1f} MB")
    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as e:
        if e.code == 416 and existing > 0:
            print("[*] 断点已到末尾，尝试校验...")
            if valid_ipsw_file(part):
                os.replace(part, dest)
                return
            part.unlink(missing_ok=True)
            return download_url(url, dest)
        raise
    status = getattr(resp, "status", 200)
    mode = "wb"
    base = 0
    if status == 206 and existing > 0:
        mode = "ab"
        base = existing
    elif status == 200:
        existing = 0
        base = 0
    clen = resp.headers.get("Content-Length")
    total = (int(clen) + base) if clen and clen.isdigit() else None
    done = base
    t0 = time.time()
    last_print = 0.0
    with open(part, mode) as f:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if time.time() - last_print >= 1.0:
                last_print = time.time()
                speed = (done - base) / max(0.1, time.time() - t0) / 1048576
                if total:
                    pct = done * 100.0 / total
                    sys.stdout.write(f"\r    下载中 {done/1048576:8.1f} / {total/1048576:8.1f} MB ({pct:5.1f}%)  {speed:6.1f} MB/s")
                else:
                    sys.stdout.write(f"\r    下载中 {done/1048576:8.1f} MB  {speed:6.1f} MB/s")
                sys.stdout.flush()
    print()
    if total and done < total:
        raise RuntimeError(f"下载不完整: {done}/{total} bytes（重新运行可断点续传）")
    if not valid_ipsw_file(part):
        raise RuntimeError(f"下载的文件不是有效 IPSW: {part}")
    os.replace(part, dest)
    print(f"[*] 下载完成: {dest} ({dest.stat().st_size/1048576:.1f} MB)")


# --------------------------------------------------------------------------
# 引导文件解析（iBoot / SEP）
# --------------------------------------------------------------------------

def parse_image4_name(name):
    # <ecid>-iPhone9,1-<version>-iBoot.img4 / ...-SEP.im4p
    m = re.match(r"^(\d+)-([A-Za-z0-9,]+)-([\d.]+)-(iBoot\.img4|SEP\.im4p)$", name)
    if m:
        return m.group(1), m.group(2), m.group(3), m.group(4)
    return None


def list_boot_sets():
    """Return list of dicts {version, ecid, iboot, sepfw, sep, source, mtime}."""
    sets = []
    # snapshots first
    if BOOTS_DIR.exists():
        for d in sorted(BOOTS_DIR.glob("*/*"), key=lambda p: p.stat().st_mtime, reverse=True):
            if not d.is_dir():
                continue
            ib = d / "iBoot.img4"
            if not ib.exists():
                continue
            parts = d.relative_to(BOOTS_DIR).parts
            ecid = parts[0] if len(parts) >= 1 else ""
            ver = parts[1] if len(parts) >= 2 else "?"
            product = ""
            try:
                for line in (d / "info.txt").read_text(encoding="utf-8").splitlines():
                    if line.startswith("product="):
                        product = line.split("=", 1)[1].strip()
            except Exception:
                pass
            sets.append({
                "version": ver, "ecid": ecid, "product": product, "iboot": ib,
                "sepfw": d / "signed-SEP.img4", "sep": d / "SEP.im4p",
                "source": "boots", "mtime": ib.stat().st_mtime,
            })
    # raw cache fallback
    if CACHE_IMAGE4.exists():
        iboots = sorted(CACHE_IMAGE4.glob("*-iBoot.img4"), key=lambda p: p.stat().st_mtime, reverse=True)
        for ib in iboots:
            info = parse_image4_name(ib.name)
            if not info:
                continue
            ecid, product, ver, _ = info
            sep = CACHE_IMAGE4 / f"{ecid}-{product}-{ver}-SEP.im4p"
            sepfw = CACHE_IMAGE4 / f"{ecid}-{product}-signed-SEP.img4"
            sets.append({
                "version": ver, "ecid": ecid, "product": product, "iboot": ib,
                "sepfw": sepfw, "sep": sep,
                "source": "cache", "mtime": ib.stat().st_mtime,
            })
    return sets


def snapshot_boot_assets(version):
    """After tethered restore, copy cache/image4 files into boots/<ecid>/<version>/."""
    if not CACHE_IMAGE4.exists():
        return None
    iboot = None
    candidates = sorted(CACHE_IMAGE4.glob(f"*-{DEVICE_ID}-{version}-iBoot.img4"), key=lambda p: p.stat().st_mtime, reverse=True)
    if candidates:
        iboot = candidates[0]
    else:
        # try any matching version suffix loosely
        for p in sorted(CACHE_IMAGE4.glob("*-iBoot.img4"), key=lambda p: p.stat().st_mtime, reverse=True):
            info = parse_image4_name(p.name)
            if info and info[2] == version:
                iboot = p
                break
    if not iboot:
        return None
    info = parse_image4_name(iboot.name)
    ecid, product, ver = (info[0], info[1], info[2]) if info else ("unknown", DEVICE_ID, version)
    dest = BOOTS_DIR / ecid / ver
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(iboot, dest / "iBoot.img4")
    sep = CACHE_IMAGE4 / f"{ecid}-{product}-{ver}-SEP.im4p"
    if sep.exists():
        shutil.copy2(sep, dest / "SEP.im4p")
    sepfw = CACHE_IMAGE4 / f"{ecid}-{product}-signed-SEP.img4"
    if sepfw.exists():
        shutil.copy2(sepfw, dest / "signed-SEP.img4")
    (dest / "info.txt").write_text(
        f"version={ver}\necid={ecid}\nproduct={product}\niboot_source={iboot}\n",
        encoding="utf-8",
    )
    print(f"[*] 引导文件已保存到: {dest}")
    for f in ("iBoot.img4", "SEP.im4p", "signed-SEP.img4"):
        fp = dest / f
        print(f"    {f:16} {'OK' if fp.exists() else '缺失'}" + (f" ({fp.stat().st_size} B)" if fp.exists() else ""))
    return dest


def choose_boot_set(version=None):
    sets = list_boot_sets()
    # keep entries matching the selected device when product is known
    if any(s.get("product") for s in sets):
        sets = [s for s in sets if (not s.get("product")) or s.get("product") == DEVICE_ID]
    if version:
        sets = [s for s in sets if s["version"] == version]
    if not sets:
        print(f"[!] 没有找到 {DEVICE_NAME} 的缓存引导文件（iBoot.img4）。")
        print("    tether 引导开机需要 3 个与设备/版本匹配的文件：")
        print("      1) iBoot.img4         (恢复时由 turdus_merula 个性化生成)")
        print("      2) signed-SEP.img4    (恢复时生成的 SEP img4)")
        print("      3) SEP.im4p           (目标版本 IPSW 里的 SEP.im4p)")
        print("    请先完成一次该版本的无 SHSH 降级（菜单 5）；或手动指定已有文件。")
        print("    注意: 不会回退使用包内默认 SEP 文件。")
        p = input("iBoot.img4 路径（直接回车取消）: ").strip().strip('"')
        if not p:
            return None
        ib = Path(p)
        if not ib.exists():
            print(f"[!] 文件不存在: {ib}")
            return None
        info = parse_image4_name(ib.name)
        ver = info[2] if info else (extract_version_from_name(ib.name) or "?")
        ecid = info[0] if info else "?"
        product = info[1] if info else DEVICE_ID
        # try to locate matching SEP files next to iBoot or in cache/image4
        sep = None
        sepfw = None
        search_dirs = [ib.parent]
        if CACHE_IMAGE4.exists():
            search_dirs.append(CACHE_IMAGE4)
        for d in search_dirs:
            if ver != "?":
                c = sorted(d.glob(f"*-{product}-{ver}-SEP.im4p"))
                if c and sep is None:
                    sep = c[0]
            c2 = sorted(d.glob("*-signed-SEP.img4"))
            if c2 and sepfw is None:
                sepfw = c2[0]
            if sep is None and sepfw is None:
                c3 = sorted(d.glob("*SEP.im4p"))
                if c3 and sep is None:
                    sep = c3[0]
        print(f"[*] iBoot: {ib}")
        if sepfw:
            print(f"[*] 自动找到 signed-SEP.img4: {sepfw}")
        if sep:
            print(f"[*] 自动找到 SEP.im4p: {sep}")
        if not sepfw or not sepfw.exists():
            q = input("signed-SEP.img4 路径（必须提供，留空=中止）: ").strip().strip('"')
            sepfw = Path(q) if q else None
            if not sepfw or not sepfw.exists():
                print("[!] 缺少 signed-SEP.img4，无法引导。")
                return None
        if not sep or not sep.exists():
            q = input("SEP.im4p 路径（必须提供，留空=中止）: ").strip().strip('"')
            sep = Path(q) if q else None
            if not sep or not sep.exists():
                print("[!] 缺少 SEP.im4p，无法引导。")
                return None
        return {"version": ver, "ecid": ecid, "product": product, "iboot": ib,
                "sepfw": sepfw, "sep": sep, "source": "manual", "mtime": ib.stat().st_mtime}
    # dedupe by (ecid, version), prefer snapshots ("boots")
    dedup = {}
    for s in sets:
        key = (s["ecid"], s["version"])
        if key not in dedup or s["source"] == "boots":
            dedup[key] = s
    sets = sorted(dedup.values(), key=lambda s: s["mtime"], reverse=True)
    print(f"找到可用的引导版本（{DEVICE_NAME}）：")
    for i, s in enumerate(sets, 1):
        tag = []
        if not (s.get("sepfw") and Path(s["sepfw"]).exists()):
            tag.append("缺 signed-SEP.img4")
        if not (s.get("sep") and Path(s["sep"]).exists()):
            tag.append("缺 SEP.im4p")
        warn = ("  [!] " + ", ".join(tag)) if tag else ""
        prod = s.get("product") or "?"
        print(f"  [{i}] iOS {s['version']:8} ECID {s['ecid']}  {prod}  ({s['source']}){warn}")
    while True:
        sel = input("选择编号（直接回车选最新的）: ").strip()
        if not sel:
            return sets[0]
        if sel.isdigit() and 1 <= int(sel) <= len(sets):
            return sets[int(sel) - 1]
        print("输入无效")


# --------------------------------------------------------------------------
# 菜单动作
# --------------------------------------------------------------------------

def action_install_driver():
    print("\n[*] 安装 imagxhci 驱动（可能需要管理员权限 / 测试签名 / 重启）")
    rc, _ = run_logged([require_exe(EXE_SETUP), "install"], "setup_install")
    if rc == 2:
        print("\n[!] 工具提示需要重启 Windows 以启用测试签名，重启后请再次选择安装驱动。")
    elif rc == 0:
        print("\n[OK] 驱动已就绪。")
    pause()


def action_uninstall_driver():
    print("\n[*] 卸载 imagxhci 驱动并还原 usbxhci")
    rc, _ = run_logged([require_exe(EXE_SETUP), "uninstall"], "setup_uninstall")
    if rc == 0:
        print("\n[OK] 控制器已交还系统驱动。")
    else:
        print("\n[!] 未完全还原，建议重启电脑后运行 status 检查。")
    pause()


def action_driver_status():
    run_logged([require_exe(EXE_SETUP), "status"], "setup_status")
    pause()


def action_pwn():
    print(f"\n[*] 请先让 {DEVICE_NAME} 进入 DFU 模式。")
    pause("进入 DFU 后按回车开始 pwn...")
    rc, _ = run_logged([require_exe(EXE_RA1N), "-D"], "pwn")
    if rc == 0:
        print("\n[OK] pwn 完成（设备串号应为 PWND:[yolo]）。")
    else:
        print("\n[!] pwn 失败，请确认设备在 DFU、驱动就绪后重试。")
    pause()


def action_tether_downgrade():
    print("\n=== 无 SHSH 降级（tethered restore） ===")
    print(f"设备: {DEVICE_NAME}")
    print("目标版本可自行选择：从下方列表输入编号，或直接输入版本号/本地 .ipsw 路径/URL。")
    info = pick_version_interactive("目标版本")
    if not info:
        print("已取消")
        pause(); return
    version, build, ipsw_path, fw = info
    print(f"\n[*] 目标: iOS {version or '?'} (build {build or '?'})")
    print(f"    IPSW: {ipsw_path}")
    print("\n[!] 恢复会清空手机数据！")
    confirm = input("确认继续？(输入 yes): ").strip().lower()
    if confirm != "yes":
        print("已取消")
        return
    print(f"\n[*] 请让 {DEVICE_NAME} 进入 DFU 模式（黑屏状态，不要进恢复模式）。")
    pause("进入 DFU 后按回车开始恢复...")
    rc, log = run_logged([require_exe(EXE_MERULA), "-o", "-y", "-P", str(ipsw_path)], f"restore_tether_{version or 'ver'}")
    text = ""
    try:
        text = log.read_bytes().decode("utf-8", "replace")
    except Exception:
        pass
    ok = ("Restore Finished" in text) or ("DONE" in text and rc == 0)
    if rc == 0 or ok:
        print("\n[OK] 恢复流程结束。")
        if version:
            snap = snapshot_boot_assets(version)
            if not snap:
                print("[!] 没在 cache/image4 里找到该版本的 iBoot.img4，引导时将报错并需要手动指定文件。")
            else:
                missing = [f for f in ("iBoot.img4", "SEP.im4p", "signed-SEP.img4") if not (snap / f).exists()]
                if missing:
                    print(f"[!] 缺少引导文件: {', '.join(missing)}；引导前需要补齐，不会使用包内默认 SEP 文件。")
        print("\n[*] 恢复完成后设备通常会重启进入恢复/黑屏，需要每次重新进 DFU 再引导开机。")
        if "yes" == input("现在立即引导开机吗？(yes/no): ").strip().lower():
            action_boot(jailbreak=False, version=version)
            return
    else:
        print(f"\n[!] 恢复可能失败（退出码 {rc}）。请查看日志: {log}")
        print("    常见原因: 网络无法访问 Apple TSS/UPS，或设备不在 DFU/连接中断。可重进 DFU 后重试。")
    pause()


def read_shsh_info(path):
    raw = Path(path).read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    data = plistlib.loads(raw)
    keys = sorted(data.keys()) if isinstance(data, dict) else []
    has_ticket = isinstance(data, dict) and ("ApImg4Ticket" in data or "ApTicket" in data)
    gen = data.get("generator") if isinstance(data, dict) else None
    return data, keys, has_ticket, gen


def action_shsh_downgrade():
    print("\n=== 有 SHSH 降级（untether） ===")
    print("注意: 需要该设备 ECID 对应的 .shsh2；能否免引导开机取决于设备 boot-nonce 是否与 SHSH 匹配。")
    shsh = input("拖入 .shsh2 文件路径: ").strip().strip('"')
    if not shsh:
        print("已取消")
        return
    p = Path(shsh)
    if not p.exists():
        print(f"[!] 文件不存在: {p}")
        pause(); return
    try:
        data, keys, has_ticket, gen = read_shsh_info(p)
        print(f"[*] SHSH 字段: {', '.join(keys[:12])}{'...' if len(keys) > 12 else ''}")
        print(f"[*] 包含 ApImg4Ticket: {'是' if has_ticket else '否'}")
        if gen:
            print(f"[*] generator: {gen}")
        if not has_ticket:
            print("[!] 警告: 未在顶层看到 ApImg4Ticket，turdus_merula 可能会报错。")
    except Exception as e:
        print(f"[!] 读取 SHSH 失败: {e}")
        pause(); return

    # derive version/build from filename or ask
    ver_guess = extract_version_from_name(p.name)
    build_guess = extract_build_from_name(p.name)
    if not ver_guess:
        # try token like 12.0 / 16A366 anywhere
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", p.name)
        if m:
            ver_guess = m.group(1)
    info = pick_version_interactive("目标版本", default_text=ver_guess or None)
    if not info:
        print("已取消")
        pause(); return
    version, build, ipsw_path, fw = info

    print(f"\n[*] 目标: iOS {version or '?'} (build {build or '?'})")
    print(f"    SHSH:   {p}")
    print(f"    IPSW:   {ipsw_path}")
    print("\n[!] 恢复会清空手机数据！确认 SHSH 的 ECID 与本机一致。")
    if input("确认继续？(输入 yes): ").strip().lower() != "yes":
        print("已取消")
        return
    print(f"\n[*] 请让 {DEVICE_NAME} 进入 DFU 模式。")
    pause("进入 DFU 后按回车开始 SHSH 恢复...")
    rc, log = run_logged(
        [require_exe(EXE_MERULA), "-w", "--load-shsh", str(p), "-y", "-P", str(ipsw_path)],
        f"restore_shsh_{version or 'ver'}",
    )
    text = ""
    try:
        text = log.read_bytes().decode("utf-8", "replace")
    except Exception:
        pass
    ok = ("Restore Finished" in text) or ("DONE" in text and rc == 0)
    if rc == 0 or ok:
        print("\n[OK] SHSH 恢复流程结束。")
        if version:
            snapshot_boot_assets(version)
        print("    如有 SHSH 且 boot-nonce 匹配，设备应可自动开机（untether）；")
        print("    若仍停在恢复/黑屏，可先用菜单 7/8 有线引导。")
    else:
        print(f"\n[!] SHSH 降级失败（退出码 {rc}），日志: {log}")
        if "boot-nonce hash validation failed" in text:
            print("    失败点是 boot-nonce 不匹配：设备当前 ApNonce 与 SHSH 票不同。")
            print("    需要先用匹配的 generator 设置设备 boot-nonce（本包 turdusra1n 的 -b 尚未实现）。")
        print("    其它常见原因: SHSH 与目标版本/ECID 不匹配、IPSW 版本不对、设备/驱动问题。")
    pause()


def action_boot(jailbreak=False, version=None):
    title = "有线引导越狱（tether boot + checkra1n）" if jailbreak else "有线引导开机（tether boot）"
    print(f"\n=== {title} ===")
    bs = choose_boot_set(version)
    if not bs:
        pause(); return
    ver = bs["version"]
    print(f"[*] 使用引导版本: iOS {ver}   iBoot: {bs['iboot']}")
    if jailbreak:
        if ver != "?" and not re.match(r"^1[234]\.", ver):
            print(f"[!] checkra1n 仅支持 iOS 12.0-14.8.1，当前缓存版本 {ver} 可能不支持越狱分支。")
            if input("仍要继续？(yes/no): ").strip().lower() != "yes":
                return
    sepfw_ok = bool(bs.get("sepfw") and Path(bs["sepfw"]).exists())
    sep_ok = bool(bs.get("sep") and Path(bs["sep"]).exists())
    missing = []
    if not sepfw_ok:
        missing.append("signed-SEP.img4")
    if not sep_ok:
        missing.append("SEP.im4p")
    if missing:
        print(f"[!] 缺少引导文件: {', '.join(missing)}（iOS {ver}）。无法引导。")
        print("    请先对该版本完成一次 tether 恢复（菜单 5）以生成 iBoot/signed-SEP 与 SEP.im4p，")
        print("    或在选择引导版本时提供对应文件。不会使用包内默认的 12.0 文件。")
        pause(); return
    print(f"[*] SEP img4 : {bs['sepfw']}")
    print(f"[*] SEP im4p : {bs['sep']}")
    cmd = [require_exe(EXE_RA1N), "-t", str(bs["iboot"]), "-i", str(bs["sepfw"]), "-p", str(bs["sep"])]
    if jailbreak:
        cmd += ["-r", "-V"]
    print("    等价命令:", " ".join(cmd))
    print(f"\n[*] 请让 {DEVICE_NAME} 进入 DFU 模式（黑屏状态）。")
    pause("进入 DFU 后按回车开始引导...")
    rc, log = run_logged(cmd, "boot_jb" if jailbreak else "boot")
    if rc == 0:
        if jailbreak:
            print("\n[OK] 越狱引导链已启动并提交 bootstrap。设备进入系统后 dropbear SSH: root / alpine（usbmux 端口 44）。")
        else:
            print("\n[OK] 引导链已完成，手机应进入 iOS 系统。")
    else:
        print(f"\n[!] 引导失败（退出码 {rc}），日志: {log}")
        print("    请确认设备在 DFU、驱动就绪；可重进 DFU 再试。")
    pause()


def action_xtest_diag():
    print("\n[*] 查看 imagxhci 端口设备串号（xtest dfuserial 1）")
    run_logged([require_exe(EXE_XTEST), "dfuserial", "1"], "xtest_dfuserial")
    pause()


def menu():
    while True:
        print()
        hr("=")
        print(f"  imagxhci × turduswin 自动化菜单  —  {DEVICE_NAME}")
        hr("=")
        print("  [1] 安装 imagxhci 驱动")
        print("  [2] 卸载 imagxhci 驱动（还原 usbxhci）")
        print("  [3] 查看驱动状态")
        print("  [4] Pwn DFU（turdusra1n -D）")
        print("  [5] 无 SHSH 降级（tether，自动下载 IPSW）")
        print("  [6] 有 SHSH 降级（untether，提供 .shsh2）")
        print("  [7] 有线引导开机（tether boot）")
        print("  [8] 有线引导越狱（tether boot + checkra1n）")
        print("  [9] 查看设备串号（xtest dfuserial）")
        print("  [10] 切换设备型号（A10 家族：iPhone 7/7 Plus、iPod touch 7、iPad 6）")
        print("  [0] 退出")
        hr("-")
        try:
            choice = input("选择操作: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        try:
            if choice == "1":
                action_install_driver()
            elif choice == "2":
                action_uninstall_driver()
            elif choice == "3":
                action_driver_status()
            elif choice == "4":
                action_pwn()
            elif choice == "5":
                action_tether_downgrade()
            elif choice == "6":
                action_shsh_downgrade()
            elif choice == "7":
                action_boot(jailbreak=False)
            elif choice == "8":
                action_boot(jailbreak=True)
            elif choice == "9":
                action_xtest_diag()
            elif choice == "10":
                select_device_interactive()
                pause()
            elif choice == "0":
                print("再见")
                return
            elif choice == "":
                continue
            else:
                print("无效选项，请输入 0-10")
        except KeyboardInterrupt:
            print("\n[已取消当前操作]")
        except Exception as e:
            print(f"\n[!] 操作出错: {e}")
            pause()


def main():
    init_console()
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    first = not CONFIG_PATH.exists()
    load_config()
    if first:
        select_device_interactive(first_run=True)
    try:
        menu()
    except KeyboardInterrupt:
        print("\n再见")
    return 0


if __name__ == "__main__":
    sys.exit(main())
