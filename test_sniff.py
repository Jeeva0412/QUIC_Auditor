from scapy.all import sniff

print(f"[*] Testing Raw Packet Capture...")

def packet_callback(packet):
    print(f"[!] Packet caught: {packet.summary()}")

# Sniff just 5 packets of ANY type, on ANY interface
sniff(prn=packet_callback, count=5)
print("[*] Test complete.")