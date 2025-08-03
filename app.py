import threading
import time
from collections import defaultdict
from queue import Queue

from flask import Flask, render_template, jsonify
from scapy.all import sniff, IP, TCP


TIME_WINDOW = 60
PORT_SCAN_THRESHOLD = 15  
SYN_FLOOD_THRESHOLD = 30  


alerts_queue = Queue()
port_scan_tracker = defaultdict(set)
syn_flood_tracker = defaultdict(int)
timestamps = defaultdict(list)


app = Flask(__name__)

@app.route("/")
def dashboard():

    return render_template("dashboard.html")

@app.route("/get_alerts")
def get_alerts():

    alerts = []
    while not alerts_queue.empty():
        alerts.append(alerts_queue.get())
    return jsonify(alerts)

def packet_analyzer(packet):

    if IP in packet:
        src_ip = packet[IP].src
        current_time = time.time()


        cleanup_old_data(current_time)

        if TCP in packet:
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags

            if flags == 'S': 
                port_scan_tracker[src_ip].add(dst_port)
                timestamps[src_ip].append(current_time)
                
                if len(port_scan_tracker[src_ip]) > PORT_SCAN_THRESHOLD:
                    alert = {
                        "timestamp": time.strftime('%Y-%m-%d %H:%M:%S'),
                        "type": "Port Scan Detected",
                        "details": f"Source IP: {src_ip} scanned {len(port_scan_tracker[src_ip])} ports."
                    }
                    alerts_queue.put(alert)
                 
                    port_scan_tracker[src_ip].clear()

         
            if flags == 'S':
                syn_flood_tracker[src_ip] += 1
                timestamps[src_ip].append(current_time)
                
                if syn_flood_tracker[src_ip] > SYN_FLOOD_THRESHOLD:
                    alert = {
                        "timestamp": time.strftime('%Y-%m-%d %H:%M:%S'),
                        "type": "SYN Flood Detected",
                        "details": f"Source IP: {src_ip} sent {syn_flood_tracker[src_ip]} SYN packets."
                    }
                    alerts_queue.put(alert)
                
                    syn_flood_tracker[src_ip] = 0

def cleanup_old_data(current_time):

    for ip in list(timestamps.keys()):
 
        timestamps[ip] = [t for t in timestamps[ip] if current_time - t < TIME_WINDOW]
        if not timestamps[ip]:
            del timestamps[ip]
            if ip in port_scan_tracker:
                del port_scan_tracker[ip]
            if ip in syn_flood_tracker:
                del syn_flood_tracker[ip]



def start_sniffer():

    print("Starting packet sniffer...")
    try:
        sniff(prn=packet_analyzer, store=0)
    except Exception as e:
        print(f"Error starting sniffer: {e}")
        print("Please ensure you are running this script with administrator/root privileges.")


if __name__ == "__main__":

    sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniffer_thread.start()

    print("Starting web dashboard... Open http://127.0.0.1:5000 in your browser.")
    app.run(host="0.0.0.0", port=5000)