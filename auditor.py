from scapy.all import sniff, IP, UDP, Raw
import time
import csv
import os
from collections import deque, defaultdict

# --- Research Parameters ---
LOG_FILE = "quic_research_data.csv"
OVERLAP_WINDOW = 5.0  # Increased to 5 seconds to account for human copy-paste speed
MAX_IAT_HISTORY = 100  # Keep recent inter-arrival times for avg computation

# --- State Manager ---
active_sessions = {}
iat_history = defaultdict(lambda: deque(maxlen=MAX_IAT_HISTORY))  # Track inter-arrival times per CID

def init_log():
    if not os.path.isfile(LOG_FILE):
        with open(LOG_FILE, 'a', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['timestamp', 'event_type', 'cid', 'src_ip', 'old_ip', 'delta_t', 'packet_count', 'avg_iat', 'label'])

def log_event(event_type, cid, src_ip, old_ip, delta_t, packet_count, avg_iat, label):
    """Log event with ML-ready features."""
    with open(LOG_FILE, 'a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            time.strftime('%Y-%m-%d %H:%M:%S'),
            event_type,
            cid,
            src_ip,
            old_ip if old_ip else "",
            round(delta_t, 6),
            packet_count,
            round(avg_iat, 6),
            label
        ])

init_log()

def process_packet(packet):
    current_time = time.time()

    if packet.haslayer(UDP) and packet.haslayer(Raw) and packet[UDP].dport == 443:
        raw_payload = bytes(packet[Raw].load)
        if len(raw_payload) < 10: return

        header_byte = raw_payload[0]
        try:
            if header_byte & 0x80: 
                dcid_len = raw_payload[5]
                dcid = raw_payload[6:6+dcid_len].hex()
            elif header_byte & 0x40:
                dcid = raw_payload[1:9].hex()
            else: return

            src_ip = packet[IP].src

            if dcid not in active_sessions:
                active_sessions[dcid] = {
                    'active_ips': {},
                    'last_ip': src_ip,
                    'attack_flagged': False,
                    'p_count': 0,
                    'start_time': current_time,
                    'last_packet_time': current_time
                }
                print(f"[+] Tracking CID: {dcid}")
            
            session = active_sessions[dcid]
            session['p_count'] += 1
            session['active_ips'][src_ip] = current_time

            # Compute inter-arrival time (time since last packet for this CID)
            iat = current_time - session['last_packet_time']
            iat_history[dcid].append(iat)
            session['last_packet_time'] = current_time

            # Compute average IAT
            avg_iat = sum(iat_history[dcid]) / len(iat_history[dcid]) if iat_history[dcid] else 0.0
            
            # Compute delta_t (time elapsed since session start)
            delta_t = current_time - session['start_time']

            # --- TARGETING RADAR ---
            # Prints when a stream is actively transmitting so you know what to attack
            if session['p_count'] % 20 == 0:
                print(f"\n[>>>] HOT STREAM: {dcid}")
                print(f"    [!] Fire attacker.py at this ID NOW!")
                print(f"    Packets: {session['p_count']}, Avg IAT: {avg_iat:.4f}s, Delta T: {delta_t:.2f}s")

            # Fade out old IPs (Increased to 5 seconds)
            stale_ips = [ip for ip, ts in session['active_ips'].items() if current_time - ts > OVERLAP_WINDOW]
            for ip in stale_ips:
                del session['active_ips'][ip]

            # --- THE OVERLAP CLASSIFIER ---
            current_active_count = len(session['active_ips'])

            if current_active_count > 1:
                if not session['attack_flagged']:  
                    print(f"\n[!!!] CRITICAL_ATTACK: Session Cloning Detected!")
                    print(f"    CID: {dcid}")
                    print(f"    Overlapping IPs: {list(session['active_ips'].keys())}")
                    log_event(
                        "HIJACK", dcid, src_ip,
                        session['last_ip'],
                        delta_t, session['p_count'], avg_iat,
                        "CRITICAL_ATTACK"
                    )
                    session['attack_flagged'] = True
            
            elif current_active_count == 1 and src_ip != session['last_ip']:
                print(f"\n[+] LEGIT_MIGRATION: Clean Network Handover")
                print(f"    CID: {dcid}")
                print(f"    Route: {session['last_ip']} -> {src_ip}")
                print(f"    Metrics: Packets={session['p_count']}, Avg IAT={avg_iat:.4f}s, Delta T={delta_t:.2f}s")
                log_event(
                    "ROAMING", dcid, src_ip,
                    session['last_ip'],
                    delta_t, session['p_count'], avg_iat,
                    "LEGIT_MIGRATION"
                )
                session['last_ip'] = src_ip
                session['attack_flagged'] = False

        except Exception as e:
            pass

# --- Execution ---
print("[*] Starting QUIC Auditor (Overlap + Radar Mode)...")
while True:
    try:
        sniff(filter="udp port 443", prn=process_packet, store=0)
    except Exception as e:
        time.sleep(1)