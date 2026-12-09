# publicip_finder

내 회선의 공인 IP를 찾는 도구입니다. 여러 방법으로 찾은 뒤 결과를 서로 맞춰 봅니다.

| 방법 | 원리 | 권한 |
|---|---|---|
| local | PC 네트워크 카드에 공인 IP가 직접 붙어 있는지 확인 | 일반 |
| upnp | 공유기에 UPnP로 WAN IP를 직접 물어봄 (`GetExternalIPAddress`) | 일반 |
| stun | STUN 서버(RFC 5389)가 보는 내 IP | 일반 |
| http | ipify 같은 IP 확인 사이트 | 일반 |
| sniff | 랜선 패킷 감청: DHCP OFFER/ACK, PPPoE IPCP, SSDP 광고, 내 MAC에서 공인 IP로 나가는 패킷 | 관리자 |

## 설치 / 실행
```
pip install scapy        # --sniff 할 때만 필요 (Windows는 Npcap도 설치)
python publicip_finder.py
sudo python publicip_finder.py --sniff --iface eth0 --timeout 120
python publicip_finder.py --list-ifaces
```

## 감청에 대해 알아둘 점
- 공유기(NAT) 뒤에 있는 랜선에서는 모든 패킷의 IP가 사설 IP(192.168.x.x 등)입니다.
  공인 IP는 공유기 WAN 쪽에만 있으므로 감청만으로는 보이지 않습니다. 이때는 upnp/stun/http 결과를 쓰세요.
- 공인 IP를 감청으로 보려면 PC를 모뎀(ONT)에 직접 연결하고 랜선을 뽑았다 다시 꽂아
  DHCP나 PPPoE 협상이 일어나게 해야 합니다.
- 공유기 WAN IP가 `100.64.x.x`이면 통신사 CGNAT입니다. 외부에서 직접 접속할 수 없습니다.

## 테스트
```
python -m unittest discover -s tests -v
```
STUN 파서는 RFC 5769 공식 테스트 벡터로, UPnP는 가짜 IGD 서버로, 감청은 직접 만든 DHCP/PPPoE 패킷으로 검증합니다.
