#!/usr/bin/env python3
"""
publicip_finder.py - 내 회선의 공인 IP를 찾는 도구

여러 방법을 동시에 써서 결과를 교차 확인합니다.

  [능동 조회]  (기본 실행)
    1. local : 내 PC 네트워크 카드에 공인 IP가 직접 붙어 있는지 확인
    2. upnp  : 공유기(라우터)에 UPnP로 "WAN 쪽 IP가 뭐냐"고 직접 질의
    3. stun  : STUN 서버에 UDP로 질의 → 외부에서 보이는 내 IP (RFC 5389)
    4. http  : HTTPS IP 확인 서비스(ipify 등)에 질의

  [수동 감청]  (--sniff, 관리자/root 권한 + scapy 필요)
    랜선에 흐르는 패킷 중 공인 IP가 드러나는 패킷만 골라서 해석합니다.
      - DHCP OFFER/ACK  : ISP 모뎀이 PC에 직접 IP를 줄 때 (yiaddr)
      - PPPoE IPCP      : PPPoE 접속 시 ISP가 할당하는 IP
      - SSDP NOTIFY     : 공유기가 광고하는 UPnP 주소 → 자동으로 WAN IP 질의
      - 공인 IP를 출발지로 하는 패킷이 내 MAC에서 나가는 경우

사용 예)
    python publicip_finder.py                 # 능동 조회 전부
    python publicip_finder.py --no-http       # 외부 웹서비스 사용 안 함
    sudo python publicip_finder.py --sniff --iface eth0 --timeout 120
    python publicip_finder.py --list-ifaces
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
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

# ---------------------------------------------------------------------------
# 공통 유틸
# ---------------------------------------------------------------------------

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598 통신사 공유 NAT 대역


def classify_ip(ip: str) -> str:
    """IP 종류를 사람이 읽을 수 있게 분류"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.version == 4 and addr in CGNAT_NET:
        return "cgnat"  # 통신사 NAT 뒤 (진짜 공인 아님)
    if addr.is_global:
        return "public"
    return "private"


def is_public(ip: str) -> bool:
    return classify_ip(ip) == "public"


@dataclass
class Finding:
    method: str
    ip: str
    detail: str = ""

    @property
    def kind(self) -> str:
        return classify_ip(self.ip)


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, method: str, ip: str, detail: str = "") -> None:
        f = Finding(method, ip, detail)
        label = {"public": "공인", "cgnat": "CGNAT", "private": "사설/특수"}.get(f.kind, f.kind)
        # 같은 방법+같은 IP 는 한 항목으로 합치고, 새 근거(detail)만 덧붙인다
        for x in self.findings:
            if x.method == f.method and x.ip == f.ip:
                if detail and detail not in x.detail:
                    x.detail = f"{x.detail}; {detail}" if x.detail else detail
                    print(f"  [+] {method:<6} {ip:<40} ({label}) {detail}", flush=True)
                return
        self.findings.append(f)
        print(f"  [+] {method:<6} {ip:<40} ({label}) {detail}", flush=True)

    def note(self, msg: str) -> None:
        self.notes.append(msg)
        print(f"  [-] {msg}", flush=True)


# LAN 장비(공유기)와 통신할 때는 시스템 프록시를 쓰면 안 된다.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# ---------------------------------------------------------------------------
# 1. 로컬 인터페이스 확인
# ---------------------------------------------------------------------------

def local_addresses() -> list[str]:
    """PC가 가진 IPv4/IPv6 주소 목록 (외부 패키지 없이)"""
    addrs: set[str] = set()

    # (a) 기본 경로로 나가는 출발지 주소 - UDP connect 는 패킷을 실제로 보내지 않는다
    for family, target in ((socket.AF_INET, ("192.0.2.1", 9)),
                           (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect(target)
                addrs.add(s.getsockname()[0])
        except OSError:
            pass

    # (b) 호스트 이름으로 조회되는 주소
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addrs.add(info[4][0].split("%")[0])
    except OSError:
        pass

    # (c) scapy 가 있으면 모든 인터페이스 주소
    try:
        from scapy.all import conf  # type: ignore
        for iface in conf.ifaces.values():
            for a in (getattr(iface, "ips", {}) or {}).values():
                for ip in a:
                    addrs.add(str(ip).split("%")[0])
    except Exception:
        pass

    return sorted(addrs)


def check_local(report: Report) -> None:
    print("\n[1] 로컬 인터페이스 확인")
    found = False
    for ip in local_addresses():
        if is_public(ip):
            report.add("local", ip, "PC에 공인 IP가 직접 할당됨")
            found = True
    if not found:
        report.note("PC 주소는 모두 사설/링크로컬 → 공유기(NAT) 뒤에 있음")


# ---------------------------------------------------------------------------
# 2. UPnP IGD - 공유기에 WAN IP 직접 질의
# ---------------------------------------------------------------------------

SSDP_ADDR = ("239.255.255.250", 1900)
IGD_SEARCH_TARGETS = (
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)
WAN_SERVICE_RE = re.compile(r"urn:schemas-upnp-org:service:WAN(IP|PPP)Connection:\d")


def parse_ssdp_location(data: bytes) -> str | None:
    """SSDP 응답/NOTIFY 에서 LOCATION 헤더 추출"""
    text = data.decode("utf-8", "replace")
    for line in text.split("\r\n"):
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "location":
            return value.strip()
    return None


def ssdp_discover(timeout: float = 3.0) -> list[str]:
    """M-SEARCH 를 멀티캐스트로 보내고 LOCATION URL 목록을 받는다"""
    locations: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.5)
        for st in IGD_SEARCH_TARGETS:
            msg = (
                "M-SEARCH * HTTP/1.1\r\n"
                f"HOST: {SSDP_ADDR[0]}:{SSDP_ADDR[1]}\r\n"
                'MAN: "ssdp:discover"\r\n'
                "MX: 2\r\n"
                f"ST: {st}\r\n"
                "\r\n"
            ).encode()
            try:
                sock.sendto(msg, SSDP_ADDR)
            except OSError:
                pass
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            loc = parse_ssdp_location(data)
            if loc and loc not in locations:
                locations.append(loc)
    finally:
        sock.close()
    return locations


def _local(tag: str) -> str:
    """'{namespace}tag' → 'tag'"""
    return tag.rsplit("}", 1)[-1]


def find_wan_services(desc_xml: bytes, location: str) -> list[tuple[str, str]]:
    """장치 설명 XML 에서 (serviceType, 절대 controlURL) 목록 추출"""
    root = ET.fromstring(desc_xml)
    base = location
    for el in root.iter():
        if _local(el.tag) == "URLBase" and el.text and el.text.strip():
            base = el.text.strip()
            break

    result = []
    for svc in root.iter():
        if _local(svc.tag) != "service":
            continue
        stype = ctrl = None
        for child in svc:
            name = _local(child.tag)
            if name == "serviceType":
                stype = (child.text or "").strip()
            elif name == "controlURL":
                ctrl = (child.text or "").strip()
        if stype and ctrl and WAN_SERVICE_RE.fullmatch(stype):
            result.append((stype, urllib.parse.urljoin(base, ctrl)))
    return result


def soap_get_external_ip(control_url: str, service_type: str, timeout: float = 4.0) -> str | None:
    body = (
        '<?xml version="1.0"?>\r\n'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:GetExternalIPAddress xmlns:u="{service_type}"></u:GetExternalIPAddress>'
        "</s:Body></s:Envelope>"
    ).encode()
    req = urllib.request.Request(
        control_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{service_type}#GetExternalIPAddress"',
        },
    )
    with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
        root = ET.fromstring(resp.read())
    for el in root.iter():
        if _local(el.tag) == "NewExternalIPAddress":
            ip = (el.text or "").strip()
            return ip or None
    return None


def query_igd(location: str, report: Report, method: str = "upnp") -> bool:
    try:
        with _NO_PROXY_OPENER.open(location, timeout=4) as resp:
            desc = resp.read()
        services = find_wan_services(desc, location)
    except Exception as e:  # noqa: BLE001
        report.note(f"{location} 설명 XML 읽기 실패: {e}")
        return False
    if not services:
        return False
    ok = False
    for stype, ctrl in services:
        try:
            ip = soap_get_external_ip(ctrl, stype)
        except Exception as e:  # noqa: BLE001
            report.note(f"{ctrl} GetExternalIPAddress 실패: {e}")
            continue
        if ip and ip != "0.0.0.0":
            host = urllib.parse.urlparse(location).hostname
            report.add(method, ip, f"공유기 {host} 의 WAN IP ({stype.split(':')[-2]})")
            ok = True
    return ok


def check_upnp(report: Report, timeout: float) -> None:
    print("\n[2] UPnP 로 공유기에 WAN IP 질의")
    locations = ssdp_discover(timeout)
    if not locations:
        report.note("UPnP 응답 없음 (공유기 설정에서 UPnP 가 꺼져 있을 수 있음)")
        return
    if not any(query_igd(loc, report) for loc in locations):
        report.note("UPnP 장치는 있었지만 WAN IP 를 알려주는 장치가 없음")


# ---------------------------------------------------------------------------
# 3. STUN (RFC 5389)
# ---------------------------------------------------------------------------

STUN_MAGIC = 0x2112A442
STUN_SERVERS = (
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
)


def build_stun_request(txid: bytes) -> bytes:
    assert len(txid) == 12
    # type=Binding Request(0x0001), length=0, magic cookie, transaction id
    return struct.pack("!HHI", 0x0001, 0, STUN_MAGIC) + txid


def parse_stun_response(data: bytes, txid: bytes) -> tuple[str, int] | None:
    """Binding Success Response 에서 (ip, port) 를 꺼낸다"""
    if len(data) < 20:
        return None
    mtype, mlen, cookie = struct.unpack("!HHI", data[:8])
    if mtype != 0x0101 or cookie != STUN_MAGIC or data[8:20] != txid:
        return None
    attrs = data[20:20 + mlen]
    mapped = None
    pos = 0
    while pos + 4 <= len(attrs):
        atype, alen = struct.unpack("!HH", attrs[pos:pos + 4])
        val = attrs[pos + 4:pos + 4 + alen]
        if len(val) < alen:
            break
        if atype in (0x0020, 0x0001) and alen >= 8:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            raw = val[4:]
            if atype == 0x0020:  # XOR-MAPPED-ADDRESS
                port ^= STUN_MAGIC >> 16
                key = struct.pack("!I", STUN_MAGIC) + (txid if family == 0x02 else b"")
                raw = bytes(b ^ k for b, k in zip(raw, key))
            if family == 0x01 and len(raw) >= 4:
                ip = socket.inet_ntop(socket.AF_INET, raw[:4])
            elif family == 0x02 and len(raw) >= 16:
                ip = socket.inet_ntop(socket.AF_INET6, raw[:16])
            else:
                ip = None
            if ip:
                if atype == 0x0020:
                    return ip, port  # XOR-MAPPED 가 우선
                mapped = (ip, port)
        pos += 4 + alen + ((4 - alen % 4) % 4)  # 4바이트 정렬 패딩
    return mapped


def stun_query(host: str, port: int, timeout: float = 2.0) -> tuple[str, int] | None:
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:
        return None
    addr = infos[0][4]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(2):  # 한 번 재전송
            txid = os.urandom(12)
            sock.sendto(build_stun_request(txid), addr)
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                try:
                    data, _ = sock.recvfrom(2048)
                except socket.timeout:
                    break
                res = parse_stun_response(data, txid)
                if res:
                    return res
    return None


def check_stun(report: Report) -> None:
    print("\n[3] STUN 서버로 외부에서 보이는 IP 확인")
    any_ok = False
    for host, port in STUN_SERVERS:
        try:
            res = stun_query(host, port)
        except OSError as e:
            report.note(f"STUN {host}: {e}")
            continue
        if res:
            report.add("stun", res[0], f"via {host}:{port}")
            any_ok = True
    if not any_ok:
        report.note("STUN 응답 없음 (UDP 가 막혀 있을 수 있음)")


# ---------------------------------------------------------------------------
# 4. HTTPS IP 확인 서비스
# ---------------------------------------------------------------------------

HTTP_SERVICES = (
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://checkip.amazonaws.com",
)


def check_http(report: Report) -> None:
    print("\n[4] HTTPS IP 확인 서비스 질의")
    for url in HTTP_SERVICES:
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                text = resp.read(200).decode("ascii", "replace").strip()
            ipaddress.ip_address(text)
        except Exception as e:  # noqa: BLE001
            report.note(f"{url}: {e}")
            continue
        report.add("http", text, f"via {urllib.parse.urlparse(url).hostname}")
    if any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")):
        report.note("주의: 프록시 환경변수가 설정되어 있어 http 결과는 프록시 서버의 IP일 수 있음")


# ---------------------------------------------------------------------------
# 5. 수동 감청 (scapy)
# ---------------------------------------------------------------------------

def parse_ipcp(ppp_payload: bytes) -> tuple[int, list[str]] | None:
    """PPP 프레임(프로토콜 2바이트 포함)이 IPCP 이면 (code, [IP-Address 옵션들]) 반환"""
    if len(ppp_payload) < 6:
        return None
    proto = struct.unpack("!H", ppp_payload[:2])[0]
    if proto != 0x8021:  # IPCP
        return None
    code, _ident, length = struct.unpack("!BBH", ppp_payload[2:6])
    opts = ppp_payload[6:2 + length]
    ips = []
    pos = 0
    while pos + 2 <= len(opts):
        otype, olen = opts[pos], opts[pos + 1]
        if olen < 2:
            break
        if otype == 3 and olen == 6:  # IP-Address
            ips.append(socket.inet_ntoa(opts[pos + 2:pos + 6]))
        pos += olen
    return code, ips


class Sniffer:
    """랜선 패킷 중 공인 IP가 드러나는 것만 해석"""

    IPCP_CODES = {1: "Configure-Request", 2: "Configure-Ack", 3: "Configure-Nak", 4: "Configure-Reject"}

    def __init__(self, report: Report, my_macs: set[str], query_upnp: bool = True):
        self.report = report
        self.my_macs = {m.lower() for m in my_macs}
        self.query_upnp = query_upnp
        self.ipcp_requests: dict[str, str] = {}  # ip -> 그 IP를 요청한 MAC
        self.seen_locations: set[str] = set()
        self.public_src_from_me: set[str] = set()

    def handle(self, pkt) -> None:  # noqa: C901
        from scapy.all import BOOTP, DHCP, PPPoE, Ether, IP, UDP, Raw  # type: ignore

        # --- DHCP: ISP 가 직접 IP 를 줄 때 ---
        if pkt.haslayer(BOOTP) and pkt.haslayer(DHCP):
            opts = {o[0]: o[1:] for o in pkt[DHCP].options if isinstance(o, tuple)}
            mtype = opts.get("message-type", (None,))[0]
            if mtype in (2, 5):  # OFFER, ACK
                yiaddr = pkt[BOOTP].yiaddr
                chaddr = ":".join(f"{b:02x}" for b in bytes(pkt[BOOTP].chaddr)[:6])
                router = opts.get("router", ("?",))[0]
                name = "DHCP-ACK" if mtype == 5 else "DHCP-OFFER"
                who = "내 PC" if chaddr in self.my_macs else f"MAC {chaddr}"
                if is_public(yiaddr) or classify_ip(yiaddr) == "cgnat":
                    self.report.add("sniff", yiaddr, f"{name} → {who} 에게 할당 (게이트웨이 {router})")
                else:
                    print(f"  [.] {name}: {who} ← {yiaddr} (사설 IP, 공유기가 준 주소)", flush=True)
            return

        # --- PPPoE IPCP: PPPoE 접속 시 할당되는 IP ---
        if pkt.haslayer(PPPoE) and pkt[PPPoE].code == 0x00:
            parsed = parse_ipcp(bytes(pkt[PPPoE].payload))
            if not parsed:
                return
            code, ips = parsed
            src = pkt[Ether].src.lower() if pkt.haslayer(Ether) else "?"
            cname = self.IPCP_CODES.get(code, str(code))
            for ip in ips:
                if ip == "0.0.0.0":
                    continue
                if code == 1:  # Request: 보낸 쪽이 "내 주소는 ip" 라고 주장
                    self.ipcp_requests[ip] = src
                elif code == 3:  # Nak: 보낸 쪽(ISP)이 상대에게 "너는 이 IP 써라"
                    self.report.add("sniff", ip, f"PPPoE IPCP {cname} (ISP 가 할당 제안, ISP측 MAC {src})")
                elif code == 2:  # Ack: Request 를 보낸 쪽의 주소로 확정
                    owner = self.ipcp_requests.get(ip)
                    if owner is None:
                        self.report.add("sniff", ip, f"PPPoE IPCP {cname} (확정된 주소, 소유자 미확인)")
                    elif owner in self.my_macs:
                        self.report.add("sniff", ip, "PPPoE IPCP Configure-Ack → 내 PC 의 공인 IP 확정")
                    elif src in self.my_macs:
                        print(f"  [.] PPPoE: ISP 측 게이트웨이 주소 {ip}", flush=True)
                    else:
                        self.report.add("sniff", ip, f"PPPoE IPCP Configure-Ack → MAC {owner} 의 주소로 확정")
            return

        # --- SSDP NOTIFY: 공유기 UPnP 주소 ---
        if pkt.haslayer(UDP) and pkt[UDP].dport == 1900 and pkt.haslayer(Raw):
            loc = parse_ssdp_location(bytes(pkt[Raw].load))
            if loc and loc not in self.seen_locations:
                self.seen_locations.add(loc)
                print(f"  [.] SSDP 광고 발견: {loc}", flush=True)
                if self.query_upnp:
                    query_igd(loc, self.report, method="sniff")
            return

        # --- 내 MAC 에서 공인 출발지 IP 로 나가는 패킷 = 내 PC 에 공인 IP ---
        if pkt.haslayer(IP) and pkt.haslayer(Ether):
            src_ip = pkt[IP].src
            if pkt[Ether].src.lower() in self.my_macs and is_public(src_ip) \
                    and src_ip not in self.public_src_from_me:
                self.public_src_from_me.add(src_ip)
                self.report.add("sniff", src_ip, "내 PC 가 이 공인 IP 를 출발지로 패킷 송신")


def my_mac_addresses(iface: str | None) -> set[str]:
    macs: set[str] = set()
    try:
        from scapy.all import conf, get_if_hwaddr  # type: ignore
        if iface:
            macs.add(get_if_hwaddr(iface))
        else:
            for i in conf.ifaces.values():
                mac = getattr(i, "mac", None)
                if mac:
                    macs.add(mac)
    except Exception:
        pass
    return {m.lower() for m in macs if m and m != "00:00:00:00:00:00"}


def run_sniff(report: Report, iface: str | None, timeout: int, query_upnp: bool) -> None:
    print(f"\n[S] 패킷 감청 시작 (인터페이스={iface or '기본'}, {timeout}초)")
    try:
        from scapy.all import sniff  # type: ignore
    except ImportError:
        report.note("scapy 가 필요합니다:  pip install scapy   (Windows 는 Npcap 도 설치)")
        return
    print("    DHCP / PPPoE / SSDP / 내 PC 송신 패킷을 기다리는 중...")
    print("    팁: 모뎀/공유기 랜선을 뽑았다 다시 꽂으면 DHCP·PPPoE 협상 패킷이 발생합니다.")
    sn = Sniffer(report, my_mac_addresses(iface), query_upnp=query_upnp)
    bpf = "udp port 67 or udp port 68 or udp port 1900 or pppoes or pppoed or ip"
    try:
        try:
            sniff(iface=iface, filter=bpf, prn=sn.handle, store=False, timeout=timeout)
        except PermissionError:
            raise
        except Exception as e:  # noqa: BLE001
            # libpcap 이 없으면 BPF 필터를 못 쓴다 → 필터 없이 받고 handle() 에서 거른다
            if "filter" not in str(e).lower():
                raise
            print("    (libpcap 없음: 필터 없이 감청합니다)", flush=True)
            sniff(iface=iface, prn=sn.handle, store=False, timeout=timeout)
    except PermissionError:
        report.note("권한 부족: Linux/macOS 는 sudo, Windows 는 관리자 권한으로 실행하세요")
    except Exception as e:  # noqa: BLE001
        report.note(f"감청 실패: {e}")


# ---------------------------------------------------------------------------
# 결과 요약
# ---------------------------------------------------------------------------

def summarize(report: Report) -> int:
    print("\n" + "=" * 60)
    print(" 결과 요약")
    print("=" * 60)
    if not report.findings:
        print(" 공인 IP 를 찾지 못했습니다.")
        return 1

    by_ip: dict[str, list[Finding]] = {}
    for f in report.findings:
        by_ip.setdefault(f.ip, []).append(f)
    for ip, fs in sorted(by_ip.items(), key=lambda kv: -len(kv[1])):
        methods = ", ".join(sorted({f.method for f in fs}))
        print(f"  {ip:<40} [{classify_ip(ip)}]  확인 방법: {methods}")

    wan = {f.ip for f in report.findings if f.method == "upnp"}
    ext = {f.ip for f in report.findings if f.method in ("stun", "http")}
    print()
    if any(classify_ip(ip) == "cgnat" for ip in wan):
        print(" ⚠ 공유기 WAN IP 가 100.64.x.x (CGNAT) 입니다. 통신사 NAT 뒤라서")
        print("   외부에서 이 회선으로 직접 접속할 수 없습니다. 통신사에 공인 IP 를 요청하세요.")
    elif wan and ext and not (wan & ext):
        print(" ⚠ 공유기 WAN IP 와 외부에서 보이는 IP 가 다릅니다.")
        print("   이중 NAT(모뎀+공유기) 또는 프록시/VPN 을 거치고 있을 수 있습니다.")
    elif wan & ext:
        print(f" ✔ 공유기 WAN IP 와 외부 확인 IP 가 일치: {', '.join(sorted(wan & ext))}")
    print(" ※ 가정용 회선은 보통 유동 IP 라서 장비(MAC)가 바뀌거나 재접속하면 IP 가 바뀔 수 있습니다.")
    return 0


def list_ifaces() -> None:
    try:
        from scapy.all import conf  # type: ignore
    except ImportError:
        print("scapy 가 필요합니다: pip install scapy")
        return
    print(conf.ifaces)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="내 회선의 공인 IP 찾기 (능동 조회 + 랜선 패킷 감청)")
    ap.add_argument("--sniff", action="store_true", help="랜선 패킷 감청 모드 (관리자 권한 필요)")
    ap.add_argument("--iface", help="감청할 네트워크 인터페이스 이름")
    ap.add_argument("--timeout", type=int, default=60, help="감청 시간(초), 기본 60")
    ap.add_argument("--ssdp-timeout", type=float, default=3.0, help="UPnP 탐색 대기 시간(초)")
    ap.add_argument("--no-local", action="store_true")
    ap.add_argument("--no-upnp", action="store_true")
    ap.add_argument("--no-stun", action="store_true")
    ap.add_argument("--no-http", action="store_true")
    ap.add_argument("--list-ifaces", action="store_true", help="인터페이스 목록 출력")
    args = ap.parse_args(argv)

    if args.list_ifaces:
        list_ifaces()
        return 0

    report = Report()
    if not args.no_local:
        check_local(report)
    if not args.no_upnp:
        check_upnp(report, args.ssdp_timeout)
    if not args.no_stun:
        check_stun(report)
    if not args.no_http:
        check_http(report)
    if args.sniff:
        run_sniff(report, args.iface, args.timeout, query_upnp=not args.no_upnp)
    return summarize(report)


if __name__ == "__main__":
    sys.exit(main())
