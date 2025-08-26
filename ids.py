import logging
from scapy.all import sniff, TCP, IP

logging.basicConfig(filename="alerts.log", level=logging.INFO, format="%(asctime)s - %(message)s")

scan_tracker = {}

def detect_scan(packet):
    if packet.haslayer(TCP) and packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        
        # Track ports scanned by each IP
        if src_ip not in scan_tracker:
            scan_tracker[src_ip] = set()
        scan_tracker[src_ip].add(dst_port)

        # Alert if more than 10 ports are scanned
        if len(scan_tracker[src_ip]) > 10:
            alert = f"[ALERT] Possible port scan from {src_ip}"
            print(alert)
            logging.info(alert)

def packet_callback(packet):
    detect_scan(packet)

sniff(prn=packet_callback, store=0)
