
from flask import Flask, render_template, jsonify 
import threading 
import atexit 
import sys 
from pathlib import Path

# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Import existing IDS module
from capture import packet_capture as ids


app = Flask(__name__)

# Start packet capture in background
stop_capture = threading.Event()

capture_thread = threading.Thread(
    target=ids.start_capture,
    args=(stop_capture,),
    daemon=True
)

capture_thread.start() 

import time 
stop_monitor = threading.Event()

def monitor_counters():
    while not stop_monitor.is_set():
        print("Live TCP Count:", ids.tcp_count)
        print("Live UDP Count:", ids.udp_count)
        print("Live ICMP Count:", ids.icmp_count)

        stop_monitor.wait(5)

monitor_thread = threading.Thread(
    target=monitor_counters,
    daemon=True
)

monitor_thread.start()

def shutdown_threads():
    stop_monitor.set()
    stop_capture.set()

    monitor_thread.join(timeout=2)
    capture_thread.join(timeout=5)

atexit.register(shutdown_threads) 
@app.route("/")
def home():

    total_packets = (
        ids.tcp_count +
        ids.udp_count +
        ids.icmp_count +
        ids.arp_count + 
        ids.other_count
    )

    return render_template(
        "index.html",
        total_packets=total_packets,
        tcp_count=ids.tcp_count,
        udp_count=ids.udp_count,
        icmp_count=ids.icmp_count,
        arp_count= ids.arp_count, 
        other_count=ids.other_count,
        total_bytes=ids.total_bytes,
        alerts=ids.get_sorted_alerts()
    )

@app.route("/source-ips")
def get_source_ips():
    return jsonify(ids.source_ip_count)


@app.route("/stats")
def get_stats():

    total_packets = (
        ids.tcp_count +
        ids.udp_count +
        ids.icmp_count +
        ids.arp_count + 
        ids.other_count
    )

    return jsonify({
        "total_packets": total_packets,
        "tcp_count": ids.tcp_count,
        "udp_count": ids.udp_count,
        "icmp_count": ids.icmp_count,
        "arp_count": ids.arp_count, 
        "total_bytes": ids.total_bytes
    })


@app.route("/alerts")
def get_alerts():

    return jsonify(ids.get_sorted_alerts()) 

@app.route('/demo-alerts')
def demo_alerts():

    ids.log_alert("Demo LOW Alert", "192.0.2.10", "LOW", "Demonstration alert")
    ids.log_alert("Demo MEDIUM Alert", "192.0.2.11", "MEDIUM", "Demonstration alert")
    ids.log_alert("Demo HIGH Alert", "192.0.2.12", "HIGH", "Demonstration alert")
    ids.log_alert("Demo CRITICAL Alert", "192.0.2.13", "CRITICAL", "Demonstration alert")

    return "All four demonstration alerts generated!" 


if __name__ == "__main__":
    app.run(debug=True, use_reloader=False) 
