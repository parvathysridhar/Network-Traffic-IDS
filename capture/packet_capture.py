from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP , ARP
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path 
from detection.detection import (
    detect_port_scan,
    detect_high_packet_activity,
    detect_repeated_tcp_connections,
    detect_syn_flood,
    detect_udp_flood,
    detect_icmp_flood
) 
from detection.detection import (
    log_alert,
    get_sorted_alerts,
    alerts,
    logged_alerts,
    ALERT_COOLDOWN_SECONDS,
    SEVERITY_PRIORITY
)  
import time
from config import (
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_TIME_WINDOW,
    SYN_PACKET_THRESHOLD,
    SYN_TIME_WINDOW,
    PACKET_ACTIVITY_THRESHOLD,
    REPEATED_CONNECTION_THRESHOLD, 
    TRUSTED_IPS 
) 


# Traffic counters
tcp_count = 0
udp_count = 0
icmp_count = 0
arp_count = 0 
other_count = 0
total_bytes = 0 
packet_filter = "ALL"  

# Source IP counter
source_ip_count = {}
destination_ip_count = {}
source_port_count = {}
# Centralized IDS alert storage  
destination_port_count = {}
tcp_source_port_count = {}
tcp_destination_port_count = {}
udp_source_port_count = {}
udp_destination_port_count = {}
source_ip_ports = {}
repeated_connection_attempts = {} 
source_ip_port_timestamps = {}
# SYN flood-like activity detection 
source_ip_syn_timestamps = {} 
# UDP flood-like activity detection
source_ip_udp_timestamps = {} 
source_ip_icmp_timestamps = {} 

def identify_port(port):
    common_ports = {
        20: "FTP Data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        3389: "RDP"
    }

    if port in common_ports:
        return common_ports[port]
    elif port >= 49152:
        return "Ephemeral"
    else:
        return "Unknown"


def identify_tcp_flags(flags):
    flag_names = {
        "S": "SYN - Connection Initiation",
        "A": "ACK - Acknowledgment",
        "F": "FIN - Connection Termination",
        "R": "RST - Connection Reset",
        "P": "PSH - Push Data",
        "U": "URG - Urgent Data"
    }

    for flag in str(flags):
        if flag in flag_names:
            print(flag_names[flag])

suspicious_ports = {
    23: "Telnet",
    135: "MS RPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "Microsoft SQL Server",
    3306: "MySQL",
    3389: "RDP"
}
def check_suspicious_port(port):
    if port in suspicious_ports:
        return suspicious_ports[port]
    else:
        return None  


def generate_alert_summary():

    report_buffer = StringIO()

    with redirect_stdout(report_buffer):

        print("\nINTRUSION DETECTION ALERT SUMMARY")
        print("=================================")

        print("Total Alerts:", len(alerts))

        severity_counts = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0
        }

        for alert in alerts:
            severity = alert["severity"]

            if severity in severity_counts:
                severity_counts[severity] += 1

        for severity, count in severity_counts.items():
            print(f"{severity} Alerts: {count}")

        print("\nDetailed Alerts")
        print("---------------")

        for alert in get_sorted_alerts():
            print("Timestamp:", alert["timestamp"])
            print("Type:", alert["alert_type"])
            print("Source IP:", alert["source_ip"])
            print("Severity:", alert["severity"])
            print("Details:", alert["details"])
            print()

    return report_buffer.getvalue() 


def process_packet(packet):
    global tcp_count, udp_count, icmp_count, arp_count, other_count, total_bytes
    global tcp_source_port_count, tcp_destination_port_count
    global udp_source_port_count, udp_destination_port_count
    global packet_filter

    if packet_filter == "ALL":
        pass 
    
    if packet_filter == "TCP" and TCP not in packet: 
        return

    elif packet_filter == "UDP" and UDP not in packet:
        return

    elif packet_filter == "ICMP" and ICMP not in packet:
        return


    # Count total bytes
    total_bytes += len(packet)

    # Get source and destination IP
    source_ip = None
    destination_ip = None

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        print("IPv4")

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

        print("IPv6")

    # Print IP information
    if source_ip is not None:
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        if source_ip not in source_ip_ports:
            source_ip_ports[source_ip] = set()

        is_trusted_ip = source_ip in TRUSTED_IPS
        
        # Count packets from each source IP
        if source_ip in source_ip_count:
            source_ip_count[source_ip] += 1
        else:
            source_ip_count[source_ip] = 1

        detect_high_packet_activity(
            source_ip,
            source_ip_count[source_ip],
            is_trusted_ip
        )

        if destination_ip in destination_ip_count:
            destination_ip_count[destination_ip] += 1
        else:
            destination_ip_count[destination_ip] = 1

    # Identify protocol and ports
    
    if TCP in packet:
        tcp_count += 1

        print("Protocol: TCP")
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        source_ip_ports[source_ip].add(dst_port)
        current_time = time.time()

        if source_ip not in source_ip_port_timestamps:
            source_ip_port_timestamps[source_ip] = []

        source_ip_port_timestamps[source_ip].append(
            (current_time, dst_port) 
        ) 

        source_ip_port_timestamps[source_ip] = [
            (timestamp, port)
            for timestamp, port in source_ip_port_timestamps[source_ip]
            if current_time - timestamp <= PORT_SCAN_TIME_WINDOW
        ]
        recent_unique_ports = {
            port
            for timestamp, port in source_ip_port_timestamps[source_ip]
        } 
        detect_port_scan(
              source_ip,
              recent_unique_ports,
              is_trusted_ip
        ) 
        tcp_flags = packet[TCP].flags 
        # Detect possible SYN-flood-like activity
        # Detect possible SYN-flood-like activity
        # Detect possible SYN-flood-like activity
        if source_ip is not None and "S" in str(tcp_flags) and "A" not in str(tcp_flags):
            detect_syn_flood(
                source_ip,
                current_time,
                is_trusted_ip,
                source_ip_syn_timestamps
            ) 
        # Track initial TCP connection attempts
        if source_ip is not None and "S" in str(tcp_flags) and "A" not in str(tcp_flags):
            connection_key = (source_ip, dst_port)

            repeated_connection_attempts[connection_key] = (
                repeated_connection_attempts.get(connection_key, 0) + 1
            )
            detect_repeated_tcp_connections(
                source_ip,
                dst_port,
                repeated_connection_attempts[(source_ip, dst_port)],
                is_trusted_ip
            ) 
        print("Source Port:", src_port)
        print("Destination Port:", dst_port)
        print("TCP Flags:", tcp_flags) 
        identify_tcp_flags(tcp_flags) 
        tcp_source_port_count[src_port] = tcp_source_port_count.get(src_port, 0) + 1
        tcp_destination_port_count[dst_port] = tcp_destination_port_count.get(dst_port, 0) + 1
        suspicious_service = check_suspicious_port(dst_port)
        if suspicious_service is not None:
            print("WARNING: Suspicious port detected!")
            print("Port:", dst_port)
            print("Service:", suspicious_service) 
        if packet[TCP].sport in source_port_count:
            source_port_count[packet[TCP].sport] += 1
        else:
            source_port_count[packet[TCP].sport] = 1
        if packet[TCP].dport in destination_port_count:
            destination_port_count[packet[TCP].dport] += 1
        else:
            destination_port_count[packet[TCP].dport] = 1
    elif UDP in packet:
        udp_count += 1
        print("Protocol: UDP")
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        if source_ip is not None:
            current_time = time.time()
            detect_udp_flood(
                source_ip,
                current_time,
                is_trusted_ip,
                source_ip_udp_timestamps
            )
        source_ip_ports[source_ip].add(dst_port)
        print("Protocol: UDP")
        print("Source Port:", src_port)
        print("Destination Port:", dst_port) 

        udp_source_port_count[src_port] = udp_source_port_count.get(src_port, 0) + 1
        udp_destination_port_count[dst_port] = udp_destination_port_count.get(dst_port, 0) + 1
        if packet[UDP].dport in destination_port_count:
            destination_port_count[packet[UDP].dport] += 1
        else:
            destination_port_count[packet[UDP].dport] = 1

    elif ICMP in packet:
        icmp_count += 1

        print("Protocol: ICMP")

        if source_ip is not None:
            current_time = time.time()
            detect_icmp_flood(
                source_ip,
                current_time,
                is_trusted_ip,
                source_ip_icmp_timestamps
            ) 
    elif ARP in packet:
        arp_count += 1
        print("Protocol: ARP")
        print("Source IP:", packet[ARP].psrc)
        print("Source MAC:", packet[ARP].hwsrc)
        print("Destination IP:", packet[ARP].pdst)
        print("Destination MAC:", packet[ARP].hwdst)
        print("ARP Operation:", packet[ARP].op)

    else:
        other_count += 1

    # Packet size
    print("Packet Length:", len(packet), "bytes")
    print("====================")

def start_capture(stop_event=None):

    print("Starting Network Traffic Capture...")

    if stop_event is None:
        sniff(
            prn=process_packet,
            store=False
        )

    else:
        while not stop_event.is_set():

            sniff(
                prn=process_packet,
                store=False,
                timeout=1,
                stop_filter=lambda packet: stop_event.is_set()
            )
    
# Capture 10 packets
if __name__ == "__main__":

    # Capture 10 packets
    packets = sniff(count=10)

    # Process each packet
    for packet in packets:
        process_packet(packet) 

    print("\nPossible Port Scan Detection")
    print("============================")

    for ip, records in source_ip_port_timestamps.items():
        unique_ports = set() 

        for timestamp, port in records:
            unique_ports.add(port)

        if ip not in TRUSTED_IPS and len(unique_ports) > PORT_SCAN_THRESHOLD:
            log_alert(
               "Possible Port Scanning",
                ip,
                "HIGH",
                f"{len(unique_ports)} unique destination ports detected within {PORT_SCAN_TIME_WINDOW} seconds"
            ) 
            print("Source IP:", ip) 
            print("Unique destination ports:", len(unique_ports)) 
    print("\nHigh Packet Activity Detection")
    print("===============================")

    print("\nRepeated TCP Connection Detection")
    print("==================================")

    # Calculate traffic statistics
    total_packets = tcp_count + udp_count + other_count + icmp_count
    if total_packets > 0:
        tcp_percentage = (tcp_count / total_packets) * 100
        udp_percentage = (udp_count / total_packets) * 100
        icmp_percentage = (icmp_count / total_packets) * 100
        other_percentage = (other_count / total_packets) * 100 
    else:
        tcp_percentage = 0
        udp_percentage = 0
        icmp_percentage = 0
        other_percentage = 0

    if total_packets > 0:
        average_packet_size = total_bytes / total_packets
    else:
        average_packet_size = 0

    report_buffer = StringIO()

    with redirect_stdout(report_buffer):
        print("\nTraffic Summary") 
        print("====================")
        print("TCP packets:", tcp_count)
        print("UDP packets:", udp_count)
        print("ICMP packets:", icmp_count)
        print("Other Packets:", other_count) 
        print("Total bytes:", total_bytes)
        print("Average packet size:", average_packet_size, "bytes")


        # Display source IP statistics
        print("\nSource IP Statistics")
        print("====================")

        for ip, count in source_ip_count.items():
            print(ip, "->", count, "packets")
        if source_ip_count:
            most_active_source = max(source_ip_count, key=source_ip_count.get)
            if source_port_count:
                most_used_source_port = max(source_port_count,key=source_port_count.get)
                print("\nMost Used Source Port")
                print("====================")
                print("Port:", most_used_source_port)
                print("Packets:", source_port_count[most_used_source_port])
            
            print("\nMost Active Source IP")
            print("====================")
            print("IP:", most_active_source)
            print("Packets:", source_ip_count[most_active_source])
        print("\nDestination IP Statistics")
        print("====================")
        for ip, count in destination_ip_count.items():
            print(ip, "->", count, "packets")
        if destination_ip_count:
            most_active_destination = max(destination_ip_count,key=destination_ip_count.get)
            
            print("\nMost Active Destination IP")
            print("====================")
            print("IP:", most_active_destination)
            print("Packets:", destination_ip_count[most_active_destination])
        print("\nDestination Port Statistics")
        print("====================")
        for port, count in destination_port_count.items():
            print(port, "->", count, "packets")
        if destination_port_count:
            most_used_port = max(destination_port_count, key=destination_port_count.get)

            print("\nMost Used Destination Port")
            print("====================")
            print("Port:", most_used_port)
            print("Packets:", destination_port_count[most_used_port])  

            print("\n===== TRAFFIC MONITORING SUMMARY =====")

        print("Total Packets:", total_packets)
        print("Total Bytes:", total_bytes)
        print("Average Packet Size:", average_packet_size, "bytes")

        if source_ip_count:
            print("Top Source IP:", most_active_source)

        if destination_ip_count:
            print("Top Destination IP:", most_active_destination)

        if source_port_count:
            print("Top Source Port:", most_used_source_port)

        if destination_port_count:
            print("Top Destination Port:", most_used_port) 

        print("\nProtocol Distribution")
        print("====================")
        print("TCP:", tcp_count, "packets", f"({tcp_percentage:.1f}%)")
        print("UDP:", udp_count, "packets", f"({udp_percentage:.1f}%)")
        print("ICMP:", icmp_count, "packets", f"({icmp_percentage:.1f}%)")
        print("Other:", other_count, "packets", f"({other_percentage:.1f}%)")

        print("\nTCP Source Ports")
        print("====================")
        for port, count in tcp_source_port_count.items():
            print(f"Port {port}: {count} packets - {identify_port(port)}")
        print("\nTCP Destination Ports")
        print("====================")
        for port, count in tcp_destination_port_count.items():
            print(f"Port {port}: {count} packets - {identify_port(port)}")
        print("\nUDP Source Ports")
        print("====================")
        for port, count in udp_source_port_count.items():
            print(f"Port {port}: {count} packets - {identify_port(port)}")
        print("\nUDP Destination Ports")
        print("====================")
        for port, count in udp_destination_port_count.items():
            print(f"Port {port}: {count} packets - {identify_port(port)}") 


    report_text = report_buffer.getvalue()
    # Intrusion Detection Summary

    port_scan_alerts = sum(
        1 for ports in source_ip_ports.values()
        if len(ports) > PORT_SCAN_THRESHOLD
    )

    high_activity_alerts = sum(
        1 for count in source_ip_count.values()
        if count > PACKET_ACTIVITY_THRESHOLD
    )

    repeated_connection_alerts = sum(
        1 for count in repeated_connection_attempts.values()
        if count > REPEATED_CONNECTION_THRESHOLD
    )

    total_alerts = (
        port_scan_alerts
        + high_activity_alerts
        + repeated_connection_alerts
    )

    detection_summary = f"""
    INTRUSION DETECTION SUMMARY
    ===========================
    Total Source IPs Monitored: {len(source_ip_count)}
    Port Scan Alerts: {port_scan_alerts}
    High Packet Activity Alerts: {high_activity_alerts}
    Repeated TCP Connection Alerts: {repeated_connection_alerts}
    Total Alerts: {total_alerts}
    Overall Status: {"ALERTS DETECTED" if total_alerts > 0 else "No threshold-based alerts detected"}
    """

    report_text += "\n" + detection_summary
    # Add IDS alert summary to the report
    alert_summary = generate_alert_summary()
    report_text += "\n" + alert_summary 


    # Display report in terminal
    print(report_text, end="")

    # Save report to file
    report_path = Path(__file__).resolve().parent.parent / "reports" / "report.txt"
    report_path.parent.mkdir(parents=True, exist_ok=True)

    report_path.write_text(report_text, encoding="utf-8")

    print("\nReport saved successfully!") 
