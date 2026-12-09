"""오프라인 검증 테스트: python -m unittest discover -s tests -v"""
import http.server
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import publicip_finder as pf  # noqa: E402

TXID = bytes.fromhex("b7e7a701bc34d686fa87dfae")
# RFC 5769 2.2 샘플 IPv4 응답 (192.0.2.1:32853)
RFC5769_V4 = bytes.fromhex(
    "0101003c2112a442b7e7a701bc34d686fa87dfae"
    "8022000b7465737420766563746f7220"
    "00200008" "0001a147e112a643"
    "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7"
    "80280004c07d4c96")
# RFC 5769 2.3 샘플 IPv6 응답
RFC5769_V6 = bytes.fromhex(
    "010100482112a442b7e7a701bc34d686fa87dfae"
    "8022000b7465737420766563746f7220"
    "00200014" "0002a1470113a9faa5d3f179bc25f4b5bed2b9d9"
    "00080014a382954e4be67bf11784c97c8292c275bfe3ed41"
    "80280004c8fb0b4c")


class TestClassify(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(pf.classify_ip("8.8.8.8"), "public")
        self.assertEqual(pf.classify_ip("192.168.0.1"), "private")
        self.assertEqual(pf.classify_ip("10.1.2.3"), "private")
        self.assertEqual(pf.classify_ip("100.64.1.1"), "cgnat")
        self.assertEqual(pf.classify_ip("169.254.1.1"), "private")
        self.assertEqual(pf.classify_ip("2606:4700::1111"), "public")


class TestStun(unittest.TestCase):
    def test_rfc5769_v4(self):
        self.assertEqual(pf.parse_stun_response(RFC5769_V4, TXID), ("192.0.2.1", 32853))

    def test_rfc5769_v6(self):
        self.assertEqual(pf.parse_stun_response(RFC5769_V6, TXID),
                         ("2001:db8:1234:5678:11:2233:4455:6677", 32853))

    def test_wrong_txid_rejected(self):
        self.assertIsNone(pf.parse_stun_response(RFC5769_V4, b"\x00" * 12))

    def test_request_format(self):
        req = pf.build_stun_request(TXID)
        self.assertEqual(req, bytes.fromhex("000100002112a442") + TXID)

    def test_against_local_server(self):
        """로컬 UDP 서버가 요청자의 주소를 XOR-MAPPED 로 돌려줌"""
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def serve():
            data, addr = srv.recvfrom(2048)
            txid = data[8:20]
            xport = addr[1] ^ (pf.STUN_MAGIC >> 16)
            xip = bytes(a ^ b for a, b in zip(socket.inet_aton(addr[0]),
                                              pf.STUN_MAGIC.to_bytes(4, "big")))
            attr = b"\x00\x20\x00\x08\x00\x01" + xport.to_bytes(2, "big") + xip
            srv.sendto(b"\x01\x01" + len(attr).to_bytes(2, "big")
                       + pf.STUN_MAGIC.to_bytes(4, "big") + txid + attr, addr)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        res = pf.stun_query("127.0.0.1", port, timeout=2)
        srv.close()
        self.assertEqual(res[0], "127.0.0.1")


DESC_XML = b"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList><service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
      <controlURL>/ctl/IPConn</controlURL>
      <eventSubURL>/evt/IPConn</eventSubURL><SCPDURL>/WANIPCn.xml</SCPDURL>
    </service></serviceList>
   </device></deviceList></device></deviceList>
 </device></root>"""

SOAP_RESP = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewExternalIPAddress>203.0.113.77</NewExternalIPAddress>
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"""


class FakeIGD(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.end_headers()
        self.wfile.write(DESC_XML)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        ok = (self.path == "/ctl/IPConn"
              and self.headers["SOAPAction"] == '"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress"'
              and b"GetExternalIPAddress" in body)
        self.send_response(200 if ok else 500)
        self.end_headers()
        self.wfile.write(SOAP_RESP if ok else b"")


class TestUpnp(unittest.TestCase):
    def test_ssdp_location(self):
        msg = (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n"
               b"Location: http://192.168.0.1:5000/rootDesc.xml\r\nST: upnp:rootdevice\r\n\r\n")
        self.assertEqual(pf.parse_ssdp_location(msg), "http://192.168.0.1:5000/rootDesc.xml")

    def test_find_services(self):
        svcs = pf.find_wan_services(DESC_XML, "http://192.168.0.1:5000/rootDesc.xml")
        self.assertEqual(svcs, [("urn:schemas-upnp-org:service:WANIPConnection:1",
                                 "http://192.168.0.1:5000/ctl/IPConn")])

    def test_query_fake_igd(self):
        httpd = http.server.HTTPServer(("127.0.0.1", 0), FakeIGD)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        report = pf.Report()
        ok = pf.query_igd(f"http://127.0.0.1:{httpd.server_port}/rootDesc.xml", report)
        httpd.shutdown()
        self.assertTrue(ok)
        self.assertEqual([f.ip for f in report.findings], ["203.0.113.77"])


class TestSniffer(unittest.TestCase):
    MY = "aa:bb:cc:dd:ee:01"
    ISP = "11:22:33:44:55:66"

    def setUp(self):
        from scapy.all import Ether  # noqa: F401
        self.report = pf.Report()
        self.sn = pf.Sniffer(self.report, {self.MY}, query_upnp=False)

    def test_dhcp_ack_public(self):
        from scapy.all import Ether, IP, UDP, BOOTP, DHCP
        mac = bytes.fromhex(self.MY.replace(":", ""))
        pkt = (Ether(src=self.ISP, dst=self.MY) / IP(src="121.134.10.1", dst="121.134.10.50")
               / UDP(sport=67, dport=68)
               / BOOTP(op=2, yiaddr="121.134.10.50", chaddr=mac)
               / DHCP(options=[("message-type", "ack"), ("router", "121.134.10.1"), "end"]))
        self.sn.handle(Ether(bytes(pkt)))
        self.assertEqual(self.report.findings[0].ip, "121.134.10.50")
        self.assertIn("내 PC", self.report.findings[0].detail)

    def test_dhcp_ack_private_ignored(self):
        from scapy.all import Ether, IP, UDP, BOOTP, DHCP
        pkt = (Ether(src=self.ISP, dst=self.MY) / IP(src="192.168.0.1", dst="192.168.0.10")
               / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="192.168.0.10")
               / DHCP(options=[("message-type", "ack"), "end"]))
        self.sn.handle(Ether(bytes(pkt)))
        self.assertEqual(self.report.findings, [])

    def _ipcp(self, src, dst, code, ident, ip):
        from scapy.all import Ether, PPPoE, Raw
        opt = bytes([3, 6]) + socket.inet_aton(ip)
        ipcp = bytes([code, ident]) + (4 + len(opt)).to_bytes(2, "big") + opt
        return Ether(bytes(Ether(src=src, dst=dst, type=0x8864) / PPPoE(sessionid=1)
                           / Raw(b"\x80\x21" + ipcp)))

    def test_pppoe_ipcp_sequence(self):
        seq = [
            self._ipcp(self.ISP, self.MY, 1, 1, "121.134.10.1"),   # ISP 자기 주소 요청
            self._ipcp(self.MY, self.ISP, 2, 1, "121.134.10.1"),   # PC 가 승인
            self._ipcp(self.MY, self.ISP, 1, 1, "0.0.0.0"),        # PC: 주소 주세요
            self._ipcp(self.ISP, self.MY, 3, 1, "58.120.33.9"),    # ISP: 이 주소 써라
            self._ipcp(self.MY, self.ISP, 1, 2, "58.120.33.9"),    # PC: 그 주소로 요청
            self._ipcp(self.ISP, self.MY, 2, 2, "58.120.33.9"),    # ISP: 확정
        ]
        for p in seq:
            self.sn.handle(p)
        details = {f.ip: f.detail for f in self.report.findings}
        self.assertEqual(set(details), {"58.120.33.9"})  # ISP 게이트웨이 주소는 내 IP 로 보고하지 않음
        self.assertTrue(any("내 PC" in f.detail for f in self.report.findings))

    def test_public_src_from_my_mac(self):
        from scapy.all import Ether, IP, TCP
        pkt = Ether(bytes(Ether(src=self.MY, dst=self.ISP) / IP(src="58.120.33.5", dst="1.1.1.1") / TCP()))
        self.sn.handle(pkt)
        self.assertEqual(self.report.findings[0].ip, "58.120.33.5")


if __name__ == "__main__":
    unittest.main()
