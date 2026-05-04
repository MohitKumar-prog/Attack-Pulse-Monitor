# Attack-Pulse-Monitor
An advanced network monitoring and security analysis tool developed in Python using Scapy. It captures live packets, analyzes traffic patterns, and detects anomalies such as ARP spoofing (MITM), ICMP flood, and high packet rates. The tool features a real-time terminal dashboard with live statistics and alert visualization, designed for educational and ethical security testing purposes.

🔹 Features / Steps
   •Captures live network packets using Scapy
   •Identifies protocols (TCP, UDP, ICMP, ARP)
Detects:
1)ARP Spoofing (MITM simulation)
2)ICMP Flood attacks
3)High packet rate (possible DDoS)
  •Displays real-time dashboard with traffic stats
  •Shows recent packet activity
  •Generates alerts for suspicious behavior
  •Tracks IP-based activity
  •Uses multithreading for smooth performance
🔹 Testing / Simulation
  •Simulated ARP Spoofing (MITM) scenarios using Bettercap in a controlled environment
  •Generated ICMP traffic to test flood detection
  •Verified alert system for abnormal traffic patterns
