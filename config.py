# Port scan detection
PORT_SCAN_THRESHOLD = 10
PORT_SCAN_TIME_WINDOW = 10

# SYN-flood-like detection
SYN_PACKET_THRESHOLD = 20
SYN_TIME_WINDOW = 10

# High packet activity detection
PACKET_ACTIVITY_THRESHOLD = 100

# Repeated TCP connection detection
REPEATED_CONNECTION_THRESHOLD = 10 
# UDP flood-like detection
UDP_PACKET_THRESHOLD = 50
UDP_TIME_WINDOW = 10 
# ICMP flood-like detection
ICMP_PACKET_THRESHOLD = 50
ICMP_TIME_WINDOW = 10 
# Trusted IP addresses excluded from detection alerts
TRUSTED_IPS = [
    "127.0.0.1"
] 