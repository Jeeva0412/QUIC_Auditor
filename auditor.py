import pyshark
import time
import asyncio

# --- Configuration ---
INTERFACE = 'Wi-Fi' 
TSHARK_PATH = r'C:\Program Files\Wireshark\tshark.exe'

# --- The State Manager ---
active_sessions = {}

def audit_quic_packet(packet):
    try:
        # --- DEBUG TRAP: Catch the attacker even if the payload is malformed ---
        if 'IP' in packet and packet.ip.src == '13.37.13.37':
            print(f"\n[!] WARNING: Raw packet detected from attacker IP (13.37.13.37)!")
            if 'QUIC' not in packet:
                print("    -> Note: Wireshark flagged the payload as malformed QUIC, but we caught it anyway.")
        # -----------------------------------------------------------------------

        if 'QUIC' in packet:
            src_ip = packet.ip.src
            
            # Safely try to get the DCID
            if hasattr(packet.quic, 'dcid'):
                dcid = packet.quic.dcid.replace(':', '') 
                current_time = time.time()

                if dcid in active_sessions:
                    known_ip = active_sessions[dcid]['current_ip']

                    # --- MIGRATION & SESSION CLONING LOGIC ---
                    if src_ip != known_ip:
                        time_diff = current_time - active_sessions[dcid]['last_seen']
                        
                        print(f"\n[!] MIGRATION DETECTED [!]")
                        print(f"    Session ID: {dcid}")
                        print(f"    Old IP:     {known_ip}")
                        print(f"    New IP:     {src_ip}")
                        
                        # Heuristic: If it migrated in under 0.5 seconds, it's an attack
                        if time_diff < 0.5:
                            print(f"    [CRITICAL] SESSION CLONING ATTACK DETECTED!")
                            print(f"    Concurrent overlap: {time_diff:.4f} seconds")
                        else:
                            print(f"    [INFO] Legitimate network migration. Gap: {time_diff:.2f} seconds")
                        
                        active_sessions[dcid]['current_ip'] = src_ip

                else:
                    active_sessions[dcid] = {'current_ip': src_ip, 'last_seen': current_time}
                    print(f"[+] New QUIC session tracked: {dcid[:8]}... from {src_ip}")

                active_sessions[dcid]['last_seen'] = current_time

    except Exception:
        pass

print(f"[*] Starting QUIC Auditor on interface: {INTERFACE}")
print("[*] Waiting for traffic...")

try:
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
except Exception as e:
    pass

try:
    capture = pyshark.LiveCapture(interface=INTERFACE, bpf_filter='udp port 443', tshark_path=TSHARK_PATH)
    for packet in capture.sniff_continuously():
        audit_quic_packet(packet)
except KeyboardInterrupt:
    print("\n[*] Auditor stopped.")