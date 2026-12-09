# 예전 PC 고정 IP 설정 찾기 (StaticIPFinder.exe)

예전 PC가 수동(고정) IP로 쓰던 랜선에 새 PC를 꽂았는데 설정값을 모를 때 쓰는 도구입니다.

## 사용 순서 (Windows)
1. **랜 포트 불부터 확인합니다.** 불이 안 켜지면 IP 문제가 아니라 드라이버, 케이블, 포트 문제입니다.
   프로그램이 먼저 진단하고 확인할 항목을 알려줍니다.
2. [Npcap](https://npcap.com/#download)을 설치합니다. 패킷 감청 드라이버이고, 기본 옵션으로 설치하면 됩니다.
3. `StaticIPFinder.exe`를 실행합니다. 관리자 권한을 자동으로 요청합니다. 3분 동안 감청한 뒤 결과가 나옵니다.
4. 추천 IP, 마스크, 게이트웨이, DNS가 나오면 `y`를 눌러 바로 적용합니다. 적용 후 ping으로 연결을 확인합니다.

옵션: `--timeout 600` (더 오래 감청), `--check-only` (링크 진단만), `--public` (인터넷 연결 후 공인 IP 확인)

## 원리
예전 PC가 없어져도 그 IP로 트래픽이 들어오면, 게이트웨이는 `who-has <예전IP>` ARP 요청을 브로드캐스트로 계속 보냅니다.
이 요청을 들으면 게이트웨이 IP와 예전 IP를 알 수 있습니다. 후보 IP는 ARP 프로브(RFC 5227)로
아무도 쓰지 않는지 실제로 확인한 뒤에만 추천합니다.
서브넷 마스크는 감청만으로는 정확히 알 수 없어 추정값입니다. 통신사 고정 IP라면 통신사 고객센터가 정확한 값을 알려줍니다.

---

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
