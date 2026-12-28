from scapy.all import conf, sniff, IP, TCP, UDP, DNS, DNSQR, Raw
from datetime import datetime


def analyse_packet(packet):

    print("\n" + "=" * 50)
    print("          BASIC NETWORK SNIFFER")
    print("=" * 50)

    print("Time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    if IP in packet:

        print("Source IP:", packet[IP].src)
        print("Destination IP:", packet[IP].dst)

        if TCP in packet:
            print("Protocol: TCP")
            print("Source Port:", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif UDP in packet:
            print("Protocol: UDP")
            print("Source Port:", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        else:
            print("Protocol: Other")

        if DNS in packet and packet[DNS].qd:
            if DNSQR in packet:
                print("DNS Query:", packet[DNSQR].qname.decode())

        # Display payload only for the synthetic sample packets
        if Raw in packet:
            print("Sample Payload:", packet[Raw].load.decode(errors="replace"))

        print("Packet Size:", len(packet), "bytes")

    else:
        print("No IP layer found.")


def live_capture():

    conf.use_pcap = True

    interface = next(
        (iface for iface in conf.ifaces.values()
         if iface.ip == "172.20.10.3"),
        None
    )

    if interface is None:
        print("Wi-Fi interface not found.")
        return

    print("\nStarting live packet capture...")
    print("Interface:", interface.name)
    print("Maximum: 10 packets")
    print("Displaying metadata only.")

    def show_packet(packet):

        if IP in packet:

            if (packet[IP].src != "172.20.10.3"
                    and packet[IP].dst != "172.20.10.3"):
                return

            print("\n------------------------------")
            print("Time:", datetime.now().strftime("%H:%M:%S"))
            print("Source IP:", packet[IP].src)
            print("Destination IP:", packet[IP].dst)

            if TCP in packet:
                print("Protocol: TCP")
                print("Source Port:", packet[TCP].sport)
                print("Destination Port:", packet[TCP].dport)

            elif UDP in packet:
                print("Protocol: UDP")
                print("Source Port:", packet[UDP].sport)
                print("Destination Port:", packet[UDP].dport)

            else:
                print("Protocol: Other")

            print("Packet Size:", len(packet), "bytes")

    try:
        sniff(
            iface=interface,
            prn=show_packet,
            count=10,
            store=False
        )

        print("\nLive capture completed!")

    except PermissionError:
        print("Permission denied. Check Npcap permissions.")

    except Exception as error:
        print("Capture error:", error)


def main():

    print("Starting Basic Network Sniffer...")

    tcp_packet = (
        IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=12345, dport=80)
        / Raw(load="Sample TCP test data")
    )

    udp_packet = (
        IP(src="192.0.2.10", dst="198.51.100.20")
        / UDP(sport=53000, dport=53)
    )

    dns_packet = (
        IP(src="192.0.2.10", dst="198.51.100.20")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )

    print("\n[1] Analysing TCP Packet")
    analyse_packet(tcp_packet)

    print("\n[2] Analysing UDP Packet")
    analyse_packet(udp_packet)

    print("\n[3] Analysing DNS Packet")
    analyse_packet(dns_packet)

    print("\nAll sample packets analysed successfully!")

    choice = input("\nStart live capture? (yes/no): ")

    if choice.lower().strip() == "yes":
        live_capture()
    else:
        print("Live capture skipped.")


if __name__ == "__main__":
    main()
