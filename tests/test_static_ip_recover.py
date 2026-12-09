import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import static_ip_recover as r  # noqa: E402
from scapy.all import ARP, BOOTP, DHCP, IP, UDP, Ether  # noqa: E402

MY = "aa:bb:cc:00:00:01"
GW, GW_MAC = "211.45.10.1", "00:11:22:33:44:55"
OLD = "211.45.10.37"


def arp_req(src_ip, src_mac, dst_ip):
    return Ether(bytes(Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
                       / ARP(op=1, psrc=src_ip, hwsrc=src_mac, pdst=dst_ip)))


class TestRecover(unittest.TestCase):
    def build(self):
        obs = r.Observer({MY}, verbose=False)
        t = 1000.0
        # 게이트웨이가 예전 IP 를 1초 간격 3회씩 반복해서 찾음 (응답 없음)
        for burst in range(4):
            for k in range(3):
                obs.handle(arp_req(GW, GW_MAC, OLD), now=t + burst * 30 + k)
        # 게이트웨이가 살아있는 장비 .20 을 한 번 찾음 → .20 은 스스로 ARP 도 보냄
        obs.handle(arp_req(GW, GW_MAC, "211.45.10.20"), now=t + 5)
        obs.handle(arp_req("211.45.10.20", "de:ad:be:ef:00:20", GW), now=t + 6)
        # .20 이 DNS 질의
        obs.handle(Ether(bytes(Ether(src="de:ad:be:ef:00:20", dst=GW_MAC)
                               / IP(src="211.45.10.20", dst="168.126.63.1") / UDP(sport=5555, dport=53))))
        # 내 PC 가 보낸 것은 무시
        obs.handle(arp_req("169.254.3.3", MY, "211.45.10.99"), now=t)
        obs.handle(arp_req("169.254.3.3", MY, "211.45.10.99"), now=t + 1)
        return obs

    def test_analysis(self):
        an = r.analyze(self.build())
        self.assertEqual(an.gateway, GW)
        self.assertEqual(an.gateway_mac, GW_MAC)
        self.assertEqual([c.ip for c in an.candidates], [OLD])
        c = an.candidates[0]
        self.assertTrue(c.by_gateway)
        self.assertEqual((c.asks, c.max_burst), (12, 3))
        self.assertEqual(an.dns, ["168.126.63.1"])
        self.assertNotIn("211.45.10.99", [x.ip for x in an.candidates])
        c.probe = "비어있음"
        self.assertEqual(an.best().ip, OLD)

    def test_probe_in_use_not_recommended(self):
        an = r.analyze(self.build())
        an.candidates[0].probe = "사용중(11:11:11:11:11:11)"
        self.assertIsNone(an.best())

    def test_dhcp_detect(self):
        obs = r.Observer({MY}, verbose=False)
        p = (Ether(src=GW_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="192.168.0.1", dst="255.255.255.255")
             / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="192.168.0.50")
             / DHCP(options=[("message-type", "offer"), ("server_id", "192.168.0.1"),
                             ("router", "192.168.0.1"), ("subnet_mask", "255.255.255.0"),
                             ("name_server", "192.168.0.1"), "end"]))
        obs.handle(Ether(bytes(p)))
        self.assertEqual(obs.dhcp_servers["192.168.0.1"]["router"], "192.168.0.1")
        self.assertEqual(r.analyze(obs).gateway, "192.168.0.1")

    def test_prefix(self):
        self.assertEqual(r.suggest_prefix(GW, OLD, []), 24)                      # 같은 /24 → /24
        self.assertEqual(r.suggest_prefix("10.0.0.1", "10.0.1.5", []), 23)
        self.assertEqual(r.suggest_prefix("10.0.0.1", "10.0.3.5", ["10.0.0.9"]), 22)
        self.assertEqual(r.prefix_to_mask(23), "255.255.254.0")

    def test_burst(self):
        self.assertEqual(r.max_burst([0, 1, 2, 30, 31, 32, 33]), 4)

    def test_netsh(self):
        cmds = r.netsh_cmds("이더넷 2", OLD, "255.255.255.0", GW, ["168.126.63.1", "8.8.8.8"])
        self.assertEqual(cmds[0], ["netsh", "interface", "ipv4", "set", "address", "이더넷 2",
                                   "static", OLD, "255.255.255.0", GW])
        self.assertIn('"이더넷 2" static', r.show_cmd(cmds[0]))
        self.assertEqual(cmds[1][5:], ["이더넷 2", "static", "168.126.63.1", "primary", "validate=no"])


if __name__ == "__main__":
    unittest.main()


class TestRobustness(unittest.TestCase):
    def test_powershell_timeout_returns_none(self):
        """사용자 PC 에서 실제로 난 오류: PowerShell 30초 타임아웃 → 예외 대신 None"""
        import subprocess
        from unittest import mock
        with mock.patch.object(r.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired("powershell", 20)):
            self.assertIsNone(r._powershell_json("Get-NetAdapter"))
        with mock.patch.object(r.subprocess, "run", side_effect=FileNotFoundError):
            self.assertIsNone(r._powershell_json("Get-NetAdapter"))

    @unittest.skipUnless(r.IS_WINDOWS, "Windows 전용")
    def test_native_matches_get_netadapter(self):
        """ctypes 구조체 레이아웃 검증: Windows API 결과가 Get-NetAdapter 와 일치해야 함"""
        native = {a.name: a for a in r._win_adapters_native()}
        rows = r._powershell_json("Get-NetAdapter | Select-Object Name,Status,MacAddress", timeout=120)
        self.assertTrue(rows)
        ps = {row["Name"]: row for row in rows}
        # Get-NetAdapter 는 TCP/IP 가 바인딩되지 않은 어댑터(예: Hyper-V 스위치에 묶인 NIC)도 보여주지만
        # GetAdaptersAddresses 는 IP 스택에 붙은 것만 준다. 공통 어댑터의 값이 일치하는지로 레이아웃을 검증.
        common = set(native) & set(ps)
        self.assertTrue(common, f"공통 어댑터 없음: native={list(native)} ps={list(ps)}")
        for name in common:
            self.assertEqual(native[name].mac, r.norm_mac(ps[name]["MacAddress"]), name)
            self.assertEqual(native[name].up, ps[name]["Status"] == "Up", name)
        # 이더넷/와이파이 어댑터는 반드시 Get-NetAdapter 에도 있어야 함 (이름을 엉뚱하게 읽지 않았는지)
        for name, a in native.items():
            if "(IfType" not in a.description:
                self.assertIn(name, ps)
