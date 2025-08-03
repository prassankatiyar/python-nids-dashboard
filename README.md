# Python Network Intrusion Detection System (NIDS) 🛡️

A lightweight, real-time Network Intrusion Detection System (NIDS) built in Python. It captures live network traffic, analyzes it for common threats, and displays alerts on a simple web-based dashboard.

---

## Features

-   **Live Packet Capture**: Monitors network traffic on a specified interface in real-time.
-   **Threat Detection**:
    -   **Port Scanning**: Detects when a single IP scans for multiple open ports.
    -   **SYN Floods**: Identifies potential Denial-of-Service (DoS) attacks.
-   **Web Dashboard**: A simple and clean UI built with Flask to display alerts as they happen.

---

## Tech Stack

-   **Backend**: Python, Flask
-   **Packet Analysis**: Scapy
-   **Frontend**: HTML, CSS, JavaScript (for fetching alerts)

