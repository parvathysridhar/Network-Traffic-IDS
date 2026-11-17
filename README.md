# Network Traffic Monitoring and Intrusion Detection System

## Objective

To develop a software system that monitors network traffic,
analyzes network packets, detects predefined suspicious traffic
patterns, generates security alerts, stores events, and displays
network information through a dashboard.

## Technologies

- Python
- Scapy
- Wireshark
- SQLite
- Flask
- HTML/CSS

## Project Modules

1. Packet Capture
2. Packet Analysis
3. Traffic Monitoring
4. Intrusion Detection
5. Alert and Logging
6. Database
7. Dashboard

## Project Workflow

Network Traffic
        ↓
Packet Capture using Scapy
        ↓
Packet Analysis
        ↓
Traffic Monitoring
        ↓
Intrusion Detection
        ↓
Alert Generation
        ↓
SQLite Database
        ↓
Flask Dashboard

## Detection Methods

The system will initially use rule-based detection methods to
identify potentially suspicious traffic patterns such as:

- Possible Port Scan
- High ICMP Traffic
- High SYN Traffic
- Excessive Connection Attempts

The detection rules identify unusual traffic patterns and do not
by themselves prove malicious activity.

## Tools

### Wireshark
Used for manually capturing, inspecting, and validating network
packets during development and testing.

### Scapy
Used in the Python application to capture and analyze network
packets programmatically.

### SQLite
Used to store packet information and security alerts.

### Flask
Used to develop the web-based dashboard.

## Project Status

Currently in development.

### Completed

- Project structure created
- Wireshark installed and configured
- Npcap installed
- Basic packet capture and analysis completed using Wireshark
- TCP, UDP, and ICMP traffic examined
- Day 2 Wireshark capture saved for testing

### Next Steps

- Python and Scapy packet capture
- Packet information extraction
- Traffic monitoring
- Intrusion detection rules
- SQLite database integration
- Flask dashboard
- Testing and documentations