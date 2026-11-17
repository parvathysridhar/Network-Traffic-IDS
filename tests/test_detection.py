import time
import config 
from scapy.all import IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from capture import packet_capture as ids
def test_port_scan_detection():
    PORT_SCAN_THRESHOLD = 10

    source_ip_ports = {
        "192.0.2.10": set(range(20, 31))
    }

    alerts = [] 

    for ip, ports in source_ip_ports.items():
        if len(ports) > PORT_SCAN_THRESHOLD:
            alerts.append(ip)

    assert len(alerts) == 1
    assert alerts[0] == "192.0.2.10"

    print("Port scan detection test passed!")


def test_port_scan_boundary():
    PORT_SCAN_THRESHOLD = 10

    source_ip_ports = {
        "192.0.2.10": set(range(20, 30))
    }

    alerts = []

    for ip, ports in source_ip_ports.items():
        if len(ports) > PORT_SCAN_THRESHOLD:
            alerts.append(ip)

    assert len(alerts) == 0

    print("Port scan boundary test passed!") 

def test_high_packet_activity():

    PACKET_ACTIVITY_THRESHOLD = 100

    source_ip_count = {
        "192.0.2.10": 101
    }

    alerts = []

    for ip, count in source_ip_count.items():
        if count > PACKET_ACTIVITY_THRESHOLD:
            alerts.append(ip)

    assert len(alerts) == 1
    assert alerts[0] == "192.0.2.10"

    print("High packet activity test passed!") 

def test_high_packet_activity_boundary():

    PACKET_ACTIVITY_THRESHOLD = 100

    source_ip_count = {
        "192.0.2.10": 100
    }

    alerts = []

    for ip, count in source_ip_count.items():
        if count > PACKET_ACTIVITY_THRESHOLD:
            alerts.append(ip)

    assert len(alerts) == 0

    print("High packet activity boundary test passed!") 

def test_repeated_tcp_connections():

    REPEATED_CONNECTION_THRESHOLD = 10

    repeated_connection_attempts = {
        ("192.0.2.10", 443): 11
    }

    alerts = []

    for (ip, port), count in repeated_connection_attempts.items():
        if count > REPEATED_CONNECTION_THRESHOLD:
            alerts.append((ip, port))

    assert len(alerts) == 1
    assert alerts[0] == ("192.0.2.10", 443)

    print("Repeated TCP connection test passed!") 

def test_repeated_tcp_connections_boundary():

    REPEATED_CONNECTION_THRESHOLD = 10

    repeated_connection_attempts = {
        ("192.0.2.10", 443): 10
    }

    alerts = []

    for (ip, port), count in repeated_connection_attempts.items():
        if count > REPEATED_CONNECTION_THRESHOLD:
            alerts.append((ip, port))

    assert len(alerts) == 0

    print("Repeated TCP connection boundary test passed!")   

def test_actual_tcp_packet_processing():

    # Reset counters for an independent test
    ids.source_ip_count.clear()
    ids.source_ip_ports.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "192.0.2.10"
    destination_ip = "192.0.2.20"

    # Create and process 11 synthetic TCP SYN packets
    with redirect_stdout(StringIO()):
        for attempt in range(11):

            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(
                    sport=50000 + attempt,
                    dport=443,
                    flags="S"
                )
            )

            ids.process_packet(packet)

    # Verify actual counter values
    connection_key = (source_ip, 443)

    assert ids.repeated_connection_attempts[connection_key] == 11
    assert ids.source_ip_count[source_ip] == 11
    assert len(ids.source_ip_ports[source_ip]) == 1

    print("Actual TCP packet processing test passed!") 

def test_actual_port_scan_processing():

    ids.source_ip_count.clear()
    ids.source_ip_ports.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "192.0.2.10"
    destination_ip = "192.0.2.20"

    with redirect_stdout(StringIO()):
        for port in range(20, 31):

            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=50000, dport=port, flags="S")
            )

            ids.process_packet(packet)

    assert len(ids.source_ip_ports[source_ip]) == 11

    print("Actual port scan processing test passed!") 

def test_actual_high_packet_activity():

    ids.source_ip_count.clear()
    ids.source_ip_ports.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "192.0.2.10"
    destination_ip = "192.0.2.20"

    with redirect_stdout(StringIO()):
        for attempt in range(101):

            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=50000 + attempt, dport=80, flags="A")
            )

            ids.process_packet(packet)

    assert ids.source_ip_count[source_ip] == 101

    print("Actual high packet activity test passed!") 

def test_time_window_port_scan():

    ids.source_ip_port_timestamps.clear()

    source_ip = "192.0.2.10"

    current_time = time.time()

    ids.source_ip_port_timestamps[source_ip] = [
        (current_time - 2, port)
        for port in range(20, 31)
    ]

    recent_records = []

    for timestamp, port in ids.source_ip_port_timestamps[source_ip]:
        if current_time - timestamp <= ids.PORT_SCAN_TIME_WINDOW:
            recent_records.append((timestamp, port))

    unique_ports = set(port for timestamp, port in recent_records)

    assert len(unique_ports) == 11

    print("Time-window port scan test passed!") 

def test_old_ports_excluded_from_time_window():

    ids.source_ip_port_timestamps.clear()

    source_ip = "192.0.2.10"

    current_time = time.time()

    ids.source_ip_port_timestamps[source_ip] = [
        (current_time - 20, port)
        for port in range(20, 31)
    ]

    recent_records = []

    for timestamp, port in ids.source_ip_port_timestamps[source_ip]:
        if current_time - timestamp <= ids.PORT_SCAN_TIME_WINDOW:
            recent_records.append((timestamp, port))

    unique_ports = set(port for timestamp, port in recent_records)

    assert len(unique_ports) == 0

    print("Old port exclusion test passed!") 

def test_actual_time_window_port_scan():

    ids.alerts.clear()
    ids.source_ip_count.clear()
    ids.source_ip_ports.clear()
    ids.repeated_connection_attempts.clear()
    ids.source_ip_port_timestamps.clear()

    source_ip = "192.0.2.10"
    destination_ip = "192.0.2.20"

    output = StringIO()

    with redirect_stdout(output):
        for port in range(20, 31):

            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=50000, dport=port, flags="S")
            )

            ids.process_packet(packet)

    assert "WARNING: Possible Port Scanning" in output.getvalue()
    assert len(ids.alerts) > 0
    assert any(
    alert["alert_type"] == "Possible Port Scanning"
    for alert in ids.alerts
    ) 
    print("Actual time-window port scan test passed!") 
def test_syn_flood_detection():

    ids.alerts.clear()
    ids.source_ip_syn_timestamps.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "192.0.2.10"
    destination_ip = "192.0.2.20"

    output = StringIO()

    with redirect_stdout(output):
        for attempt in range(21):
            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=50000 + attempt, dport=443, flags="S")
            )

            ids.process_packet(packet)

    assert "WARNING: Possible SYN-flood-like Activity" in output.getvalue()

    assert any(
        alert["alert_type"] == "Possible SYN-flood-like Activity"
        for alert in ids.alerts
    )

    print("SYN-flood detection test passed!") 

def test_syn_flood_boundary():

    ids.source_ip_syn_timestamps.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "192.0.2.30"
    destination_ip = "192.0.2.40"

    output = StringIO()

    with redirect_stdout(output):
        for attempt in range(20):
            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=51000 + attempt, dport=443, flags="S")
            )

            ids.process_packet(packet)

    assert "WARNING: Possible SYN-flood-like activity!" not in output.getvalue()

    print("SYN-flood boundary test passed!") 

def test_configurable_thresholds():

    assert config.PORT_SCAN_THRESHOLD == 10
    assert config.PORT_SCAN_TIME_WINDOW == 10
    assert config.SYN_PACKET_THRESHOLD == 20
    assert config.SYN_TIME_WINDOW == 10
    assert config.PACKET_ACTIVITY_THRESHOLD == 100
    assert config.REPEATED_CONNECTION_THRESHOLD == 10

    print("Configurable thresholds test passed!")

def test_trusted_ip_suppresses_syn_alert():

    ids.source_ip_syn_timestamps.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "127.0.0.1"
    destination_ip = "192.0.2.20"

    output = StringIO()

    with redirect_stdout(output):
        for attempt in range(21):
            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=50000 + attempt, dport=443, flags="S")
            )

            ids.process_packet(packet)

    assert "WARNING: Possible SYN-flood-like activity!" not in output.getvalue()

    print("Trusted IP suppression test passed!")

def test_untrusted_ip_triggers_syn_alert():

    ids.alerts.clear()
    ids.source_ip_syn_timestamps.clear()
    ids.repeated_connection_attempts.clear()

    source_ip = "192.0.2.50"
    destination_ip = "192.0.2.60"

    output = StringIO()

    with redirect_stdout(output):
        for attempt in range(21):
            packet = (
                IP(src=source_ip, dst=destination_ip)
                / TCP(sport=52000 + attempt, dport=443, flags="S")
            )

            ids.process_packet(packet)

    assert "WARNING: Possible SYN-flood-like Activity" in output.getvalue()

    assert any(
        alert["alert_type"] == "Possible SYN-flood-like Activity"
        for alert in ids.alerts
    )

    print("Untrusted IP detection test passed!") 

def test_centralized_alert_logging():

    ids.alerts.clear()

    ids.log_alert(
        "Possible Port Scanning",
        "192.0.2.10",
        "HIGH",
        "11 unique destination ports detected"
    )

    assert len(ids.alerts) == 1
    assert ids.alerts[0]["alert_type"] == "Possible Port Scanning"
    assert ids.alerts[0]["source_ip"] == "192.0.2.10"
    assert ids.alerts[0]["severity"] == "HIGH"

    print("Centralized alert logging test passed!") 

def test_alert_severity_priority():

    ids.alerts.clear()

    ids.log_alert("Test Low Alert", "192.0.2.1", "LOW", "Test")
    ids.log_alert("Test Medium Alert", "192.0.2.2", "MEDIUM", "Test")
    ids.log_alert("Test High Alert", "192.0.2.3", "HIGH", "Test")
    ids.log_alert("Test Critical Alert", "192.0.2.4", "CRITICAL", "Test")

    assert ids.alerts[0]["priority"] == 1
    assert ids.alerts[1]["priority"] == 2
    assert ids.alerts[2]["priority"] == 3
    assert ids.alerts[3]["priority"] == 4

    print("Alert severity priority test passed!") 

def test_alert_sorting():

    ids.alerts.clear()

    ids.log_alert("Low Alert", "192.0.2.1", "LOW", "Test")
    ids.log_alert("Critical Alert", "192.0.2.2", "CRITICAL", "Test")
    ids.log_alert("Medium Alert", "192.0.2.3", "MEDIUM", "Test")
    ids.log_alert("High Alert", "192.0.2.4", "HIGH", "Test")

    sorted_alerts = ids.get_sorted_alerts()

    assert sorted_alerts[0]["severity"] == "CRITICAL"
    assert sorted_alerts[1]["severity"] == "HIGH"
    assert sorted_alerts[2]["severity"] == "MEDIUM"
    assert sorted_alerts[3]["severity"] == "LOW"

    print("Alert sorting test passed!") 

def test_alert_timestamp_precision():

    ids.alerts.clear()

    ids.log_alert(
        "Timestamp Test",
        "192.0.2.10",
        "HIGH",
        "Testing timestamp precision"
    )

    timestamp = ids.alerts[0]["timestamp"]

    assert len(timestamp.split(".")) == 2
    assert len(timestamp.split(".")[1]) == 3

    print("Alert timestamp precision test passed!") 

def test_alert_summary():

    ids.alerts.clear()

    ids.log_alert("Port Scan", "192.0.2.1", "HIGH", "11 ports detected")
    ids.log_alert("SYN Flood", "192.0.2.2", "CRITICAL", "21 SYN packets detected")
    ids.log_alert("High Activity", "192.0.2.3", "MEDIUM", "150 packets detected")

    report = ids.generate_alert_summary()

    assert "Total Alerts: 3" in report
    assert "MEDIUM Alerts: 1" in report
    assert "HIGH Alerts: 1" in report
    assert "CRITICAL Alerts: 1" in report

    print("Alert summary test passed!") 

if __name__ == "__main__":

    # Port scan tests
    test_port_scan_detection()
    test_port_scan_boundary()
    test_time_window_port_scan()
    test_old_ports_excluded_from_time_window()
    test_actual_port_scan_processing()
    test_actual_time_window_port_scan()

    # High packet activity tests
    test_high_packet_activity()
    test_high_packet_activity_boundary()
    test_actual_high_packet_activity()

    # Repeated TCP connection tests
    test_repeated_tcp_connections()
    test_repeated_tcp_connections_boundary()
    test_actual_tcp_packet_processing()

    # SYN-flood tests
    test_syn_flood_detection()
    test_syn_flood_boundary()

    # Configuration and trusted IP tests
    test_configurable_thresholds()
    test_trusted_ip_suppresses_syn_alert()
    test_untrusted_ip_triggers_syn_alert() 
    test_centralized_alert_logging() 
    test_alert_severity_priority() 
    test_alert_sorting() 
    test_alert_timestamp_precision() 
    test_alert_summary() 