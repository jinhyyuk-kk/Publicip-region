#!/usr/bin/env python3
"""
static_ip_recover.py - 예전 PC의 '수동(고정) IP 설정'을 랜선 감청으로 되찾는 도구

동작 순서
  1) 랜 카드 / 케이블 링크 상태 진단  (불이 안 들어오면 감청 자체가 불가능)
  2) 랜선 감청 (IP 설정이 없어도 됨 - 2계층에서 받음)
       - 게이트웨이(공유기/ISP 장비)가 아직도 예전 PC의 IP를 찾는 ARP 요청
       - 살아 있는 다른 장비들의 ARP
       - 다른 장비들이 쓰는 DNS 서버, DHCP 서버 존재 여부
  3) 후보 IP 에 ARP 프로브(RFC 5227)를 보내 '아무도 안 쓰는지' 실제 확인
  4) IP / 서브넷 마스크 / 게이트웨이 / DNS 추천 + netsh 명령 출력, 원하면 바로 적용

원리
  예전 PC가 사라져도, 그 IP로 오는 트래픽이 있으면 게이트웨이는
  "who-has <예전IP> tell <게이트웨이IP>" ARP 를 브로드캐스트로 반복해서 보낸다.
  브로드캐스트는 같은 스위치의 모든 포트로 가므로 새 PC 에서 들을 수 있다.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field


def _fix_console_encoding() -> None:
    """Windows 에서 출력을 파일/파이프로 돌리면 cp1252·cp949 로 인코딩되어 한글·기호에서 죽는 문제 방지"""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


_fix_console_encoding()

IS_WINDOWS = platform.system() == "Windows"
FROZEN = getattr(sys, "frozen", False)
NPCAP_DLL = r"C:\Windows\System32\Npcap\wpcap.dll"
NPCAP_URL = "https://npcap.com/#download"


def norm_mac(mac: str | None) -> str:
    return (mac or "").replace("-", ":").lower()


def is_usable_ipv4(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_link_local or a.is_multicast
                or a.is_loopback or a == ipaddress.IPv4Address("255.255.255.255"))


# ---------------------------------------------------------------------------
# 1. 어댑터 / 링크 진단
# ---------------------------------------------------------------------------

@dataclass
class Adapter:
    name: str
    description: str
    status: str          # Up / Disconnected / Disabled / Not Present ...
    mac: str
    speed: str = ""

    @property
    def up(self) -> bool:
        return self.status.lower() == "up"

    @property
    def looks_wireless(self) -> bool:
        d = (self.name + " " + self.description).lower()
        return any(k in d for k in ("wi-fi", "wifi", "wireless", "802.11", "무선", "wlan"))

    @property
    def looks_virtual(self) -> bool:
        d = (self.name + " " + self.description).lower()
        return any(k in d for k in ("virtual", "hyper-v", "vmware", "virtualbox", "loopback",
                                    "bluetooth", "tap-", "wan miniport", "vpn", "docker", "veth"))


def _powershell_json(cmd: str, timeout: float = 20):
    """PowerShell 실행. 멈추거나(WMI 고장 등) 실패하면 None 을 돌려주고 절대 예외를 던지지 않는다."""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"[Console]::OutputEncoding=[Text.Encoding]::UTF8; {cmd} | ConvertTo-Json -Depth 3"],
            capture_output=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        text = out.stdout.decode("utf-8", "replace").strip()
        if not text:
            return []
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except Exception:  # noqa: BLE001  (TimeoutExpired, JSON 오류, powershell 없음 ...)
        return None


# --- Windows: iphlpapi.GetAdaptersAddresses 직접 호출 (PowerShell/WMI 를 거치지 않아 멈추지 않음) ---

IF_TYPE_ETHERNET = 6
IF_TYPE_LOOPBACK = 24
IF_TYPE_WIFI = 71
OPER_STATUS = {1: "Up", 2: "Down", 3: "Testing", 4: "Unknown", 5: "Dormant",
               6: "NotPresent", 7: "Disconnected"}  # 7 = LowerLayerDown (케이블 빠짐)


def _win_adapters_native() -> list[Adapter]:
    import ctypes
    from ctypes import wintypes

    class IP_ADAPTER_ADDRESSES(ctypes.Structure):
        pass

    # 필요한 필드(TransmitLinkSpeed)까지만 정의. 리스트는 Next 포인터로만 따라가므로 충분하다.
    IP_ADAPTER_ADDRESSES._fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_wchar_p),
        ("Description", ctypes.c_wchar_p),
        ("FriendlyName", ctypes.c_wchar_p),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
        ("Mtu", wintypes.ULONG),
        ("IfType", wintypes.ULONG),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", wintypes.DWORD),
        ("ZoneIndices", wintypes.ULONG * 16),
        ("FirstPrefix", ctypes.c_void_p),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
    ]

    GetAdaptersAddresses = ctypes.windll.iphlpapi.GetAdaptersAddresses
    GetAdaptersAddresses.argtypes = [wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
                                     ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    GetAdaptersAddresses.restype = wintypes.ULONG
    flags = 0x2 | 0x4 | 0x8  # SKIP_ANYCAST | SKIP_MULTICAST | SKIP_DNS_SERVER
    size = wintypes.ULONG(32 * 1024)
    for _ in range(5):
        buf = ctypes.create_string_buffer(size.value)
        ret = GetAdaptersAddresses(0, flags, None, buf, ctypes.byref(size))
        if ret == 0:
            break
        if ret != 111:  # ERROR_BUFFER_OVERFLOW 이면 size 가 갱신되어 재시도
            raise OSError(ret, "GetAdaptersAddresses 실패")
    else:
        raise OSError(111, "GetAdaptersAddresses 버퍼 부족")

    res = []
    p = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    while p:
        a = p.contents
        if a.IfType != IF_TYPE_LOOPBACK:
            n = min(a.PhysicalAddressLength, 8)
            mac = ":".join(f"{b:02x}" for b in bytes(a.PhysicalAddress)[:n])
            desc = a.Description or ""
            if a.IfType == IF_TYPE_WIFI and "wi-fi" not in desc.lower():
                desc += " (Wi-Fi)"
            elif a.IfType != IF_TYPE_ETHERNET:
                desc += f" (IfType {a.IfType})"   # 터널/PPP 등 → looks_virtual 에서 걸러짐
            speed = a.TransmitLinkSpeed
            sp = "" if not speed or speed == 0xFFFFFFFFFFFFFFFF else (
                f"{speed // 10**9} Gbps" if speed >= 10**9 else f"{speed // 10**6} Mbps")
            res.append(Adapter(a.FriendlyName or a.AdapterName.decode(errors="replace"), desc,
                               OPER_STATUS.get(a.OperStatus, str(a.OperStatus)), mac, sp))
        p = a.Next
    return res


def _oem_decode(b: bytes) -> str:
    enc = "cp949"
    try:
        import ctypes
        enc = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    except Exception:  # noqa: BLE001
        pass
    try:
        return b.decode(enc, "replace")
    except LookupError:
        return b.decode("cp949", "replace")


def netsh_interface_table() -> str:
    """'사용 안 함' 으로 꺼진 어댑터까지 보여준다 (GetAdaptersAddresses 에는 안 나옴)"""
    try:
        r = subprocess.run(["netsh", "interface", "show", "interface"], capture_output=True,
                           timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return _oem_decode(r.stdout).strip()
    except Exception:  # noqa: BLE001
        return ""


def list_adapters() -> list[Adapter]:
    if IS_WINDOWS:
        try:
            return _win_adapters_native()
        except Exception as e:  # noqa: BLE001
            print(f"  (Windows API 로 어댑터 조회 실패: {e} → PowerShell 로 재시도)")
        rows = _powershell_json(
            "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress,LinkSpeed")
        if rows is None:
            print("  (PowerShell 도 응답 없음)")
            return []
        return [Adapter(r.get("Name") or "", r.get("InterfaceDescription") or "",
                        str(r.get("Status") or ""), norm_mac(r.get("MacAddress")),
                        str(r.get("LinkSpeed") or "")) for r in rows]
    # Linux
    res = []
    base = "/sys/class/net"
    if os.path.isdir(base):
        for n in sorted(os.listdir(base)):
            if n == "lo":
                continue
            def rd(f):
                try:
                    with open(os.path.join(base, n, f)) as fh:
                        return fh.read().strip()
                except OSError:
                    return ""
            oper = rd("operstate")
            carrier = rd("carrier")
            status = "Up" if oper == "up" or carrier == "1" else ("Disconnected" if oper else "Unknown")
            res.append(Adapter(n, n, status, norm_mac(rd("address"))))
    return res


def problem_devices() -> list[str] | None:
    """드라이버가 없거나 오류 난 장치 (Windows). 새 PC 에 랜 드라이버가 없으면 여기에 뜬다.
    PowerShell/WMI 가 멈추면 None."""
    if not IS_WINDOWS:
        return []
    rows = _powershell_json(
        "Get-PnpDevice -PresentOnly | Where-Object { $_.Status -ne 'OK' -and "
        "($_.Class -eq 'Net' -or -not $_.Class -or $_.Class -eq 'Other') } | "
        "Select-Object FriendlyName,Class,Status", timeout=25)
    if rows is None:
        return None
    return [f"{r.get('FriendlyName') or '(이름 없음)'} [{r.get('Class') or '드라이버 없음'}] {r.get('Status')}"
            for r in rows]


LINK_CHECKLIST = """\
  랜선 불(링크)이 안 들어오는 것은 IP 설정과 무관한 '물리적' 문제입니다.
  IP 를 틀리게 넣어도 불은 들어옵니다. 아래를 순서대로 확인하세요.

   1. 랜 드라이버: 장치 관리자에 '이더넷 컨트롤러' 가 노란 느낌표로 보이면
      메인보드 제조사 사이트에서 LAN 드라이버(Realtek/Intel 등)를 받아 설치
      (다른 PC나 휴대폰 USB 테더링으로 받아서 옮기면 됨)
   2. 어댑터 사용 안 함: 제어판 > 네트워크 연결 에서 '이더넷' 이 회색이면 우클릭 > 사용
   3. 케이블: 딸깍 소리 날 때까지 끝까지 꽂기, 다른 랜선으로 교체해 보기
   4. 벽/스위치 포트: 예전 PC가 꽂혀 있던 바로 그 포트인지 확인.
      다른 포트, 혹은 노트북을 같은 선에 꽂아 불이 들어오는지 확인
   5. 스위치 포트 보안: 회사·건물 스위치가 예전 PC의 MAC 만 허용하도록 설정돼 있으면
      다른 PC를 꽂는 순간 포트가 차단(err-disabled)되어 불이 꺼집니다.
      → 네트워크 관리자에게 포트 해제 요청 필요
   6. BIOS 에서 Onboard LAN 이 Disabled 인지 확인
   7. 속도 문제: 어댑터 속성 > 고급 > '속도 및 이중' 을 '자동 협상' 으로
"""


def diagnose_link(adapters: list[Adapter]) -> Adapter | None:
    print("\n[1] 랜 카드 / 링크 상태")
    if not adapters:
        print("  네트워크 어댑터가 하나도 보이지 않습니다. → 랜 드라이버가 설치되지 않았을 가능성이 큽니다.")
    for a in adapters:
        tag = "무선" if a.looks_wireless else ("가상" if a.looks_virtual else "유선")
        print(f"  - {a.name:<22} [{tag}] 상태={a.status:<12} MAC={a.mac or '-'} {a.speed}")

    wired = [a for a in adapters if not a.looks_wireless and not a.looks_virtual]
    up = [a for a in wired if a.up]
    if up:
        a = up[0]
        print(f"\n  [OK] 유선 링크 정상: '{a.name}' (속도 {a.speed or '?'})")
        return a

    print("\n  [X] 연결된(Up) 유선 어댑터가 없습니다.")
    if IS_WINDOWS:
        table = netsh_interface_table()
        if table:
            print("\n  Windows 인터페이스 목록 ('사용 안 함' 인 어댑터도 표시):")
            for line in table.splitlines():
                print("     " + line)
        print("\n  장치 관리자 검사 중... (최대 25초)", flush=True)
        bad = problem_devices()
        if bad is None:
            print("  [주의] Windows 장치 관리 기능(PowerShell/WMI)이 응답하지 않습니다.")
            print("         네트워크 드라이버가 꼬였거나 없는 경우 흔히 생깁니다 → 아래 1번부터 확인하세요.")
        elif bad:
            print("  [주의] 드라이버 문제가 있는 장치 (랜 드라이버 미설치 가능성 높음):")
            for b in bad:
                print(f"     · {b}")
        else:
            print("  드라이버 오류 장치 없음.")
    print()
    print(LINK_CHECKLIST)
    return None


# ---------------------------------------------------------------------------
# 2. 감청 데이터 수집 / 분석
# ---------------------------------------------------------------------------

@dataclass
class Observer:
    my_macs: set[str]
    ip_mac: dict[str, str] = field(default_factory=dict)               # ARP 송신자로 확인된 살아있는 장비
    asks: Counter = field(default_factory=Counter)                      # (asker_ip, target_ip) -> 횟수
    ask_times: dict = field(default_factory=lambda: defaultdict(list))  # target_ip -> [시각]
    asker_mac: dict[str, str] = field(default_factory=dict)
    mac_src_ips: dict = field(default_factory=lambda: defaultdict(set)) # MAC -> 그 MAC 이 보낸 IP 출발지들
    dns: Counter = field(default_factory=Counter)
    dhcp_servers: dict[str, dict] = field(default_factory=dict)
    packets: int = 0
    verbose: bool = True

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"   {time.strftime('%H:%M:%S')} {msg}", flush=True)

    def handle(self, pkt, now: float | None = None) -> None:
        from scapy.all import ARP, BOOTP, DHCP, Ether, IP, UDP  # type: ignore
        now = time.time() if now is None else now
        self.packets += 1
        src_mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else ""
        if src_mac in self.my_macs:
            return

        if pkt.haslayer(ARP):
            a = pkt[ARP]
            psrc, pdst, hwsrc = a.psrc, a.pdst, norm_mac(a.hwsrc)
            if is_usable_ipv4(psrc) and psrc not in self.ip_mac:
                self.ip_mac[psrc] = hwsrc
                self._log(f"장비 발견: {psrc:<15} ({hwsrc})")
            if a.op == 1 and is_usable_ipv4(pdst) and pdst != psrc:  # who-has (psrc==pdst 는 GARP)
                key = (psrc, pdst)
                self.asks[key] += 1
                self.ask_times[pdst].append(now)
                self.asker_mac[psrc] = hwsrc
                n = sum(c for (_, t), c in self.asks.items() if t == pdst)
                if n in (2, 5, 10) or n % 25 == 0:
                    self._log(f"ARP: {psrc} 가 {pdst} 를 찾는 중 (누적 {n}회)")
            return

        if pkt.haslayer(BOOTP) and pkt.haslayer(DHCP):
            opts = {o[0]: o[1:] for o in pkt[DHCP].options if isinstance(o, tuple)}
            if opts.get("message-type", (None,))[0] in (2, 5):
                sid = str(opts.get("server_id", (pkt[IP].src if pkt.haslayer(IP) else "?",))[0])
                if sid not in self.dhcp_servers:
                    info = {
                        "router": opts.get("router", (None,))[0],
                        "mask": opts.get("subnet_mask", (None,))[0],
                        "dns": [str(x) for x in opts.get("name_server", ())],
                    }
                    self.dhcp_servers[sid] = info
                    self._log(f"DHCP 서버 발견: {sid} (게이트웨이 {info['router']}, 마스크 {info['mask']})")
            return

        if pkt.haslayer(IP):
            ip = pkt[IP]
            if src_mac:
                self.mac_src_ips[src_mac].add(ip.src)
            if pkt.haslayer(UDP):
                u = pkt[UDP]
                if u.dport == 53 and is_usable_ipv4(ip.dst):
                    self.dns[ip.dst] += 1
                elif u.sport == 53 and is_usable_ipv4(ip.src):
                    self.dns[ip.src] += 1


@dataclass
class Candidate:
    ip: str
    asks: int
    askers: list[str]
    by_gateway: bool
    max_burst: int
    probe: str = "미확인"   # 미확인 / 비어있음 / 사용중(MAC)


@dataclass
class Analysis:
    gateway: str | None
    gateway_mac: str | None
    candidates: list[Candidate]
    alive: dict[str, str]
    dns: list[str]
    dhcp: dict[str, dict]

    def best(self) -> Candidate | None:
        free = [c for c in self.candidates if c.probe == "비어있음"]
        pool = free or [c for c in self.candidates if c.probe == "미확인"]
        return pool[0] if pool else None


def max_burst(times: list[float], window: float = 10.0) -> int:
    """window 초 안에 몰린 최대 요청 수 - 응답 없을 때 재시도하면 크게 나온다"""
    ts = sorted(times)
    best = j = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def analyze(obs: Observer) -> Analysis:
    # 게이트웨이 추정: (1) 여러 IP 를 찾는 ARP 송신자 (2) 여러 출발지 IP 를 실어 나르는 MAC (라우터)
    score: Counter = Counter()
    targets_by: dict[str, set] = defaultdict(set)
    for (asker, target), _ in obs.asks.items():
        targets_by[asker].add(target)
    for asker, ts in targets_by.items():
        score[asker] += 2 * len(ts)
    for mac, ips in obs.mac_src_ips.items():
        if len(ips) >= 3:
            for ip, m in obs.ip_mac.items():
                if m == mac:
                    score[ip] += 3 * len(ips)
    for info in obs.dhcp_servers.values():
        if info.get("router"):
            score[str(info["router"])] += 50
    for ip in list(score):
        if ip.endswith(".1") or ip.endswith(".254"):
            score[ip] += 1
    gateway = score.most_common(1)[0][0] if score else None
    gw_mac = obs.ip_mac.get(gateway) or obs.asker_mac.get(gateway) if gateway else None

    # 후보: ARP 로 찾고 있지만, 그 IP 로 ARP 를 보낸 적 없는(살아있지 않은 것 같은) 주소
    per_target: dict[str, list] = defaultdict(list)
    for (asker, target), c in obs.asks.items():
        per_target[target].append((asker, c))
    cands = []
    for target, lst in per_target.items():
        if target in obs.ip_mac:          # 그 IP 가 스스로 ARP 를 보냈다 = 살아 있음
            continue
        total = sum(c for _, c in lst)
        if total < 2:
            continue
        cands.append(Candidate(
            ip=target, asks=total, askers=sorted(a for a, _ in lst),
            by_gateway=any(a == gateway for a, _ in lst),
            max_burst=max_burst(obs.ask_times[target]),
        ))
    cands.sort(key=lambda c: (not c.by_gateway, -c.max_burst, -c.asks))
    dns = [ip for ip, _ in obs.dns.most_common(3)]
    return Analysis(gateway, gw_mac, cands, dict(obs.ip_mac), dns, obs.dhcp_servers)


def suggest_prefix(gateway: str, ip: str, alive: list[str]) -> int:
    """게이트웨이와 후보 IP(+같은 /24 의 살아있는 장비)를 모두 포함하는 가장 좁은 대역.
    단, /24 보다 좁게는 추천하지 않는다(너무 좁으면 게이트웨이와 통신 불가 위험)."""
    pts = [ipaddress.IPv4Address(gateway), ipaddress.IPv4Address(ip)]
    gw24 = ipaddress.IPv4Network(f"{gateway}/24", strict=False)
    pts += [ipaddress.IPv4Address(a) for a in alive if ipaddress.IPv4Address(a) in gw24]
    lo, hi = int(min(pts)), int(max(pts))
    prefix = 32
    while prefix > 0 and (lo >> (32 - prefix)) != (hi >> (32 - prefix)):
        prefix -= 1
    return min(prefix, 24)


def prefix_to_mask(p: int) -> str:
    return str(ipaddress.IPv4Network(f"0.0.0.0/{p}").netmask)


# ---------------------------------------------------------------------------
# 3. ARP 프로브 (RFC 5227): 후보 IP 를 누가 쓰고 있는지 확인
# ---------------------------------------------------------------------------

def arp_probe(iface: str, my_mac: str, ip: str, timeout: float = 2.0) -> str | None:
    """응답한 MAC 반환, 아무도 응답 없으면 None"""
    from scapy.all import ARP, Ether, srp  # type: ignore
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff", src=my_mac) / ARP(
        op=1, hwsrc=my_mac, psrc="0.0.0.0", hwdst="00:00:00:00:00:00", pdst=ip)
    ans, _ = srp(pkt, iface=iface, timeout=timeout, retry=2, verbose=False)
    for _, r in ans:
        if r.haslayer(ARP) and r[ARP].op == 2 and r[ARP].psrc == ip:
            return norm_mac(r[ARP].hwsrc)
    return None


# ---------------------------------------------------------------------------
# 4. 결과 출력 / 적용
# ---------------------------------------------------------------------------

def netsh_cmds(adapter: str, ip: str, mask: str, gw: str, dns: list[str]) -> list[list[str]]:
    # 어댑터 이름은 위치 인자로 넘긴다 (subprocess 가 공백 있는 이름을 "..." 로 감싸줌)
    cmds = [["netsh", "interface", "ipv4", "set", "address", adapter,
             "static", ip, mask, gw]]
    if dns:
        cmds.append(["netsh", "interface", "ipv4", "set", "dnsservers", adapter,
                     "static", dns[0], "primary", "validate=no"])
        for d in dns[1:]:
            cmds.append(["netsh", "interface", "ipv4", "add", "dnsservers", adapter,
                         d, "index=2", "validate=no"])
    return cmds


def show_cmd(c: list[str]) -> str:
    return " ".join(f'"{x}"' if " " in x else x for x in c)


def ping(host: str) -> bool:
    flag = "-n" if IS_WINDOWS else "-c"
    r = subprocess.run(["ping", flag, "2", host], capture_output=True)
    return r.returncode == 0


def report_and_apply(an: Analysis, adapter: Adapter | None, apply: bool | None) -> int:
    print("\n" + "=" * 64)
    print(" 분석 결과")
    print("=" * 64)
    print(f"  살아있는 장비 {len(an.alive)}대: " + ", ".join(sorted(an.alive, key=ipaddress.IPv4Address)[:12])
          + (" ..." if len(an.alive) > 12 else ""))
    print(f"  게이트웨이 추정: {an.gateway or '찾지 못함'}" + (f"  ({an.gateway_mac})" if an.gateway_mac else ""))
    if an.dns:
        print(f"  다른 장비가 쓰는 DNS: {', '.join(an.dns)}")

    if an.dhcp:
        print("\n  [참고] 이 네트워크에는 DHCP 서버가 있습니다:")
        for sid, info in an.dhcp.items():
            print(f"     {sid}  게이트웨이={info['router']} 마스크={info['mask']} DNS={info['dns']}")
        print("     → 고정 IP 가 꼭 필요한 게 아니라면 '자동으로 IP 주소 받기' 로 두면 됩니다.")

    if an.candidates:
        print("\n  누군가 계속 찾고 있지만 응답이 없는 IP (예전 PC 의 IP 후보):")
        print(f"     {'IP':<16}{'요청수':>6}{'10초내 최대':>10}  {'게이트웨이가 찾음':<8}  프로브결과   찾는 장비")
        for c in an.candidates[:10]:
            print(f"     {c.ip:<16}{c.asks:>6}{c.max_burst:>10}  {'예' if c.by_gateway else '아니오':<8}  "
                  f"{c.probe:<10} {', '.join(c.askers[:3])}")

    best = an.best()
    if not best or not an.gateway:
        print("\n  [X] 예전 IP 를 특정하지 못했습니다.")
        print("     · 감청 시간을 늘려 다시 해보세요 (--timeout 600). 외부에서 예전 IP 로 접속 시도가 있어야 보입니다.")
        print("     · 통신사 고정 IP 라면 통신사(KT/SK/LG 등) 고객센터에 회선 번호로 문의하면")
        print("       IP / 서브넷 마스크 / 게이트웨이 / DNS 를 알려줍니다. 이게 가장 확실합니다.")
        print("     · 회사 네트워크라면 전산 담당자에게 문의하세요. 임의 IP 를 쓰면 충돌이 날 수 있습니다.")
        return 1

    prefix = suggest_prefix(an.gateway, best.ip, list(an.alive))
    mask = prefix_to_mask(prefix)
    dns = an.dns[:2] or ["8.8.8.8", "1.1.1.1"]
    print("\n" + "-" * 64)
    print(" 추천 설정")
    print("-" * 64)
    print(f"  IP 주소       : {best.ip}   (게이트웨이가 찾고 있고, 프로브 결과 {best.probe})")
    print(f"  서브넷 마스크 : {mask}   (/{prefix}, 추정값)")
    print(f"  기본 게이트웨이: {an.gateway}")
    print(f"  DNS           : {', '.join(dns)}" + ("" if an.dns else "   (감청으로 못 찾아서 공용 DNS 제안)"))
    print("\n  ※ 서브넷 마스크는 감청만으로는 정확히 알 수 없어 추정값입니다. 인터넷이 되면 문제없습니다.")
    print("  ※ 통신사가 IP 를 예전 PC 의 MAC 에 묶어 둔 경우, 설정이 맞아도 안 될 수 있습니다 → 통신사 문의.")

    name = adapter.name if adapter else "이더넷"
    cmds = netsh_cmds(name, best.ip, mask, an.gateway, dns)
    print("\n  관리자 명령 프롬프트에서 직접 적용하려면:")
    for c in cmds:
        print("    " + show_cmd(c))

    if not IS_WINDOWS or adapter is None:
        return 0
    if apply is None:
        try:
            apply = input("\n  지금 이 설정을 적용할까요? (y/N): ").strip().lower() == "y"
        except EOFError:
            apply = False
    if not apply:
        return 0
    for c in cmds:
        r = subprocess.run(c, capture_output=True)
        out = (r.stdout + r.stderr).decode("cp949", "replace").strip()
        print(f"   {'OK ' if r.returncode == 0 else '실패'} {show_cmd(c)} {out}")
    print("\n  5초 후 연결 확인...")
    time.sleep(5)
    gw_ok = ping(an.gateway)
    net_ok = ping("8.8.8.8")
    print(f"   게이트웨이 {an.gateway} ping: {'성공' if gw_ok else '실패'}")
    print(f"   인터넷 8.8.8.8 ping       : {'성공' if net_ok else '실패'}")
    if gw_ok and not net_ok:
        print("   → 게이트웨이까지는 되는데 인터넷이 안 됩니다. 서브넷 마스크나 통신사 MAC 바인딩을 확인하세요.")
    if not gw_ok:
        print("   → 게이트웨이 응답 없음. 마스크를 255.255.255.0 으로 바꿔보거나 통신사/관리자에게 문의하세요.")
        print("     되돌리기:  netsh interface ipv4 set address \"%s\" dhcp" % name)
    return 0 if gw_ok else 1


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def pick_adapter_manually(adapters: list[Adapter]) -> Adapter | None:
    """자동 판별에 실패했을 때(예: USB 랜 어댑터가 가상으로 분류) 연결된 어댑터 중 직접 선택"""
    up = [a for a in adapters if a.up]
    if not up or not sys.stdin or not sys.stdin.isatty():
        return None
    print("  자동으로 고르지 못했지만 연결(Up)된 어댑터가 있습니다. 랜선이 꽂힌 어댑터를 고르세요:")
    for i, a in enumerate(up, 1):
        print(f"    {i}) {a.name}  - {a.description}")
    try:
        choice = input("  번호 (엔터=취소): ").strip()
    except EOFError:
        return None
    if choice.isdigit() and 1 <= int(choice) <= len(up):
        return up[int(choice) - 1]
    return None


def ensure_capture_driver() -> bool:
    if IS_WINDOWS and not os.path.exists(NPCAP_DLL):
        print("\n  [X] 패킷 감청 드라이버 Npcap 이 설치되어 있지 않습니다.")
        print(f"      {NPCAP_URL} 에서 'Npcap installer' 를 받아 기본 옵션으로 설치한 뒤 다시 실행하세요.")
        print("      (Wireshark 를 설치하면 Npcap 도 같이 설치됩니다)")
        try:
            if input("      다운로드 페이지를 열까요? (y/N): ").strip().lower() == "y":
                import webbrowser
                webbrowser.open(NPCAP_URL)
        except EOFError:
            pass
        return False
    return True


def run(args) -> int:
    print("=" * 64)
    print(" 예전 PC 고정 IP 설정 찾기 (랜선 감청)")
    print("=" * 64)
    adapters = list_adapters()
    if args.iface:
        adapter = next((a for a in adapters if a.name == args.iface), None) \
            or Adapter(args.iface, args.iface, "Up", "")
        diagnose_link(adapters)
    else:
        adapter = diagnose_link(adapters)
    if args.check_only:
        return 0 if adapter else 2
    if adapter is None:
        adapter = pick_adapter_manually(adapters)
    if adapter is None:
        print("  링크가 올라온 뒤(랜 포트 불이 켜진 뒤) 다시 실행하세요.")
        return 2
    if not ensure_capture_driver():
        return 3

    try:
        from scapy.all import get_if_hwaddr, sniff  # type: ignore
    except Exception as e:  # noqa: BLE001
        print(f"  scapy 로드 실패: {e}")
        return 3
    my_mac = adapter.mac
    if not my_mac:
        try:
            my_mac = norm_mac(get_if_hwaddr(adapter.name))
        except Exception:  # noqa: BLE001
            my_mac = ""

    print(f"\n[2] '{adapter.name}' 감청 중... {args.timeout}초 (Ctrl+C 로 일찍 끝내기)")
    print("    IP 설정이 비어 있어도 됩니다. 예전 IP 로 접속 시도가 들어올 때마다 기록됩니다.")
    obs = Observer({my_mac} if my_mac else set())
    try:
        try:
            sniff(iface=adapter.name, filter="arp or udp port 53 or udp port 67 or udp port 68 or ip",
                  prn=obs.handle, store=False, timeout=args.timeout)
        except Exception as e:  # noqa: BLE001
            if "filter" not in str(e).lower():
                raise
            sniff(iface=adapter.name, prn=obs.handle, store=False, timeout=args.timeout)
    except KeyboardInterrupt:
        print("   (중단 - 지금까지 받은 것으로 분석)")
    except PermissionError:
        print("  권한 부족: 관리자 권한으로 실행하세요.")
        return 3
    except Exception as e:  # noqa: BLE001
        print(f"  감청 실패: {e}")
        return 3
    print(f"   받은 패킷 {obs.packets}개")

    an = analyze(obs)
    if an.candidates and my_mac:
        print("\n[3] 후보 IP 에 ARP 프로브로 실제 사용 여부 확인")
        for c in an.candidates[:10]:
            try:
                who = arp_probe(adapter.name, my_mac, c.ip)
            except Exception as e:  # noqa: BLE001
                print(f"   {c.ip}: 프로브 실패 ({e})")
                continue
            c.probe = "비어있음" if who is None else f"사용중({who})"
            print(f"   {c.ip:<16} → {c.probe}")
    return report_and_apply(an, adapter, True if args.yes else None)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="예전 PC 의 고정 IP 설정을 랜선 감청으로 찾기")
    ap.add_argument("--iface", help="어댑터 이름 (기본: 연결된 유선 어댑터 자동 선택)")
    ap.add_argument("--timeout", type=int, default=180, help="감청 시간(초), 기본 180")
    ap.add_argument("--check-only", action="store_true", help="링크 진단만 하고 종료")
    ap.add_argument("--yes", action="store_true", help="묻지 않고 추천 설정 적용")
    ap.add_argument("--public", action="store_true", help="공인 IP 확인 모드 (인터넷 연결 후)")
    args = ap.parse_args(argv)
    if args.public:
        import publicip_finder
        return publicip_finder.main([])
    return run(args)


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        code = 130
    if FROZEN and IS_WINDOWS:
        try:
            input("\n엔터를 누르면 종료합니다...")
        except EOFError:
            pass
    sys.exit(code)
