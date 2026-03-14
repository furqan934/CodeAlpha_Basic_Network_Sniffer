from scapy.all import *

def packet_callback(packet):

    if packet.haslayer(IP):

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        print("\n==============================")

        if packet.haslayer(TCP):
            print("Protocol :", "TCP")
            print("Source IP :", src_ip)
            print("Source Port :", packet[TCP].sport)
            print("Destination IP :", dst_ip)
            print("Destination Port :", packet[TCP].dport)

        elif packet.haslayer(UDP):
            print("Protocol :", "UDP")
            print("Source IP :", src_ip)
            print("Source Port :", packet[UDP].sport)
            print("Destination IP :", dst_ip)
            print("Destination Port :", packet[UDP].dport)

        elif packet.haslayer(ICMP):
            print("Protocol :", "ICMP")
            print("Source IP :", src_ip)
            print("Destination IP :", dst_ip)

print("Starting Network Sniffer...")
print("Press CTRL + C to stop\n")

sniff(filter="ip", prn=packet_callback, store=False)
