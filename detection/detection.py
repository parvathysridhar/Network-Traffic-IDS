import time
from config import (
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_TIME_WINDOW,
    PACKET_ACTIVITY_THRESHOLD,
    REPEATED_CONNECTION_THRESHOLD,
    SYN_TIME_WINDOW,
    SYN_PACKET_THRESHOLD,
    UDP_PACKET_THRESHOLD,
    UDP_TIME_WINDOW,
    ICMP_PACKET_THRESHOLD, 
    ICMP_TIME_WINDOW
) 
alerts = []
logged_alerts = {}

ALERT_COOLDOWN_SECONDS = 60

SEVERITY_PRIORITY = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
} 
def log_alert(alert_type, source_ip, severity, details):

    alert_key = (alert_type, source_ip, severity, details)

    current_time = time.time()

    last_logged = logged_alerts.get(alert_key)

    if last_logged is not None:
        if current_time - last_logged < ALERT_COOLDOWN_SECONDS:
            return

    logged_alerts[alert_key] = current_time

    alert = {
        "timestamp": time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(current_time)
        ) + f".{int(current_time * 1000) % 1000:03d}",

        "alert_type": alert_type,
        "source_ip": source_ip,
        "severity": severity,
        "priority": SEVERITY_PRIORITY.get(severity, 0),
        "details": details
    }

    alerts.append(alert)

    print("\nWARNING:", alert_type)
    print("Source IP:", source_ip)
    print("Severity:", severity)
    print("Details:", details)


def get_sorted_alerts():

    return sorted(
        alerts,
        key=lambda alert: alert["priority"],
        reverse=True
    ) 

def detect_port_scan(source_ip, recent_unique_ports, is_trusted_ip):

    if not is_trusted_ip and len(recent_unique_ports) > PORT_SCAN_THRESHOLD:

        log_alert(
            "Possible Port Scanning",
            source_ip,
            "HIGH",
            f"{len(recent_unique_ports)} unique destination ports detected within {PORT_SCAN_TIME_WINDOW} seconds"
        ) 


from config import PORT_SCAN_THRESHOLD, PORT_SCAN_TIME_WINDOW



def detect_port_scan(source_ip, recent_unique_ports, is_trusted_ip):

    if not is_trusted_ip and len(recent_unique_ports) > PORT_SCAN_THRESHOLD:
        log_alert(
            "Possible Port Scanning",
            source_ip,
            "HIGH",
            f"{len(recent_unique_ports)} unique destination ports detected within {PORT_SCAN_TIME_WINDOW} seconds"
        )

def detect_high_packet_activity(source_ip, packet_count, is_trusted_ip):

    if not is_trusted_ip and packet_count > PACKET_ACTIVITY_THRESHOLD:
        log_alert(
            "High Packet Activity",
            source_ip,
            "MEDIUM",
            f"{packet_count} packets detected"
        ) 

def detect_repeated_tcp_connections(source_ip, destination_port, connection_count, is_trusted_ip):

    if not is_trusted_ip and connection_count > REPEATED_CONNECTION_THRESHOLD:
        log_alert(
            "Repeated TCP Connection Attempts",
            source_ip,
            "MEDIUM",
            f"{connection_count} connection attempts to destination port {destination_port}"
        )
def detect_syn_flood(source_ip, current_time, is_trusted_ip, source_ip_syn_timestamps):

    if source_ip not in source_ip_syn_timestamps:
        source_ip_syn_timestamps[source_ip] = []

    source_ip_syn_timestamps[source_ip].append(current_time)

    source_ip_syn_timestamps[source_ip] = [
        timestamp
        for timestamp in source_ip_syn_timestamps[source_ip]
        if current_time - timestamp <= SYN_TIME_WINDOW
    ]

    if not is_trusted_ip and len(source_ip_syn_timestamps[source_ip]) > SYN_PACKET_THRESHOLD:
        log_alert(
            "Possible SYN-flood-like Activity",
            source_ip,
            "CRITICAL",
            f"{len(source_ip_syn_timestamps[source_ip])} SYN packets detected within {SYN_TIME_WINDOW} seconds"
        ) 

def detect_udp_flood(source_ip, current_time, is_trusted_ip, source_ip_udp_timestamps):

    if source_ip not in source_ip_udp_timestamps:
        source_ip_udp_timestamps[source_ip] = []

    source_ip_udp_timestamps[source_ip].append(current_time)

    source_ip_udp_timestamps[source_ip] = [
        timestamp
        for timestamp in source_ip_udp_timestamps[source_ip]
        if current_time - timestamp <= UDP_TIME_WINDOW
    ]

    if not is_trusted_ip and len(source_ip_udp_timestamps[source_ip]) > UDP_PACKET_THRESHOLD:
        log_alert(
            "Possible UDP Flood-like Activity",
            source_ip,
            "HIGH",
            f"{len(source_ip_udp_timestamps[source_ip])} UDP packets detected within {UDP_TIME_WINDOW} seconds"
        ) 

def detect_icmp_flood(source_ip, current_time, is_trusted_ip, source_ip_icmp_timestamps):

    if source_ip not in source_ip_icmp_timestamps:
        source_ip_icmp_timestamps[source_ip] = []

    source_ip_icmp_timestamps[source_ip].append(current_time)

    source_ip_icmp_timestamps[source_ip] = [
        timestamp
        for timestamp in source_ip_icmp_timestamps[source_ip]
        if current_time - timestamp <= ICMP_TIME_WINDOW
    ]

    if not is_trusted_ip and len(source_ip_icmp_timestamps[source_ip]) > ICMP_PACKET_THRESHOLD:
        log_alert(
            "Possible ICMP Flood-like Activity",
            source_ip,
            "HIGH",
            f"{len(source_ip_icmp_timestamps[source_ip])} ICMP packets detected within {ICMP_TIME_WINDOW} seconds"
        ) 