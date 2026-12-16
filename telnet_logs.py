import struct

def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return ~s & 0xffff

def build_eth_ipv4_tcp(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b''):
    eth = dst_mac + src_mac + b'\x08\x00'
    total_len = 20 + 20 + len(payload)
    src_ip_b = bytes(map(int, src_ip.split('.')))
    dst_ip_b = bytes(map(int, dst_ip.split('.')))

    ip_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 54321, 0x4000, 64, 6, 0, src_ip_b, dst_ip_b)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 54321, 0x4000, 64, 6, checksum(ip_no_csum), src_ip_b, dst_ip_b)

    tcp_no_csum = struct.pack('!HHIIBBHHH', src_port, dst_port, seq, ack, (5 << 4), flags, 65535, 0, 0)
    pseudo = struct.pack('!4s4sBBH', src_ip_b, dst_ip_b, 0, 6, 20 + len(payload))
    tcp_hdr = struct.pack('!HHIIBBHHH', src_port, dst_port, seq, ack, (5 << 4), flags, 65535, checksum(pseudo + tcp_no_csum + payload), 0)

    return eth + ip_hdr + tcp_hdr + payload

# Escenario realista del laboratorio: VLAN 99 (Management) -> cybersw1001
client_mac = b'\x00\x0c\x29\x4a\x11\x22'
switch_mac = b'\x00\x1e\xbd\x9c\x44\x01'
client_ip = '10.10.99.50'   # Laptop en red
switch_ip = '10.10.99.10'   # cybersw1001 (Catalyst 9200)
sport, dport = 51422, 23
c_seq, s_seq = 1000, 5000
SYN, SYN_ACK, ACK, PSH_ACK = 0x02, 0x12, 0x10, 0x18

packets = []
ts = 1765890000.000000

def add_pkt(direction, flags, payload=b'', dt=0.015):
    global c_seq, s_seq, ts
    ts += dt
    if direction == 'c2s':
        pkt = build_eth_ipv4_tcp(client_mac, switch_mac, client_ip, switch_ip, sport, dport, c_seq, s_seq, flags, payload)
        c_seq += len(payload) + (1 if flags & SYN else 0)
    else:
        pkt = build_eth_ipv4_tcp(switch_mac, client_mac, switch_ip, client_ip, dport, sport, s_seq, c_seq, flags, payload)
        s_seq += len(payload) + (1 if flags & SYN else 0)
    packets.append((ts, pkt))

# 1. Handshake TCP (3 vías)
add_pkt('c2s', SYN, dt=0.01)
add_pkt('s2c', SYN_ACK, dt=0.005)
add_pkt('c2s', ACK, dt=0.002)

# 2. Banner de Telnet en cybersw1001
add_pkt('s2c', PSH_ACK, b"\r\nUser Access Verification\r\n\r\nUsername: ", dt=0.04)
add_pkt('c2s', ACK, dt=0.005)

# 3. Usuario 'admin' enviado carácter por carácter (comportamiento real de Telnet) + eco del switch
for ch in [b'a', b'd', b'm', b'i', b'n', b'\r\n']:
    add_pkt('c2s', PSH_ACK, ch, dt=0.12)
    add_pkt('s2c', PSH_ACK, ch if ch != b'\r\n' else b'\r\nPassword: ', dt=0.008)

# 4. Contraseña 'CiscoLab2026!' en texto claro (el switch no hace eco, pero viaja legible en el paquete)
for ch in [b'C', b'i', b's', b'c', b'o', b'L', b'a', b'b', b'2', b'0', b'2', b'6', b'!', b'\r\n']:
    add_pkt('c2s', PSH_ACK, ch, dt=0.10)
    if ch != b'\r\n':
        add_pkt('s2c', ACK, dt=0.005)

# 5. Entrada a modo privilegiado (enable)
add_pkt('s2c', PSH_ACK, b"\r\ncybersw1001>", dt=0.05)
add_pkt('c2s', PSH_ACK, b"enable\r\n", dt=0.40)
add_pkt('s2c', PSH_ACK, b"enable\r\nPassword: ", dt=0.01)
add_pkt('c2s', PSH_ACK, b"EnableSecret99!\r\n", dt=0.60)
add_pkt('s2c', PSH_ACK, b"\r\ncybersw1001#", dt=0.04)

# 6. Consulta de configuración donde se evidencia el FAIL de RB08
add_pkt('c2s', PSH_ACK, b"show running-config | include line vty|transport\r\n", dt=0.50)
resp = (
    b"show running-config | include line vty|transport\r\n"
    b"line vty 0 4\r\n"
    b" transport input telnet ssh\r\n"
    b"line vty 5 15\r\n"
    b" transport input telnet ssh\r\n"
    b"cybersw1001#"
)
add_pkt('s2c', PSH_ACK, resp, dt=0.03)
add_pkt('c2s', ACK, dt=0.01)

output_file = "telnet_cleartext_demo_cybersw1001.pcap"
with open(output_file, "wb") as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for pkt_ts, pkt_data in packets:
        sec = int(pkt_ts)
        usec = int(round((pkt_ts - sec) * 1_000_000))
        f.write(struct.pack('<IIII', sec, usec, len(pkt_data), len(pkt_data)))
        f.write(pkt_data)

print(f"Listo: {output_file} ({len(packets)} paquetes)")
