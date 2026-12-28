# CodeAlpha Internship – Basic Network Sniffer

## Project Overview

This project is developed as part of the **CodeAlpha Cyber Security Internship – Task 1: Basic Network Sniffer**.

A Basic Network Sniffer is a Python-based application that captures and analyses network packets. It helps understand how data travels across a network and identifies important packet information such as source IP address, destination IP address, protocols, port numbers and packet size.

The project uses the Scapy library to analyse sample packets and perform live packet capture on a selected network interface.

## Objectives

- Understand basic network traffic and packet structures.
- Identify source and destination IP addresses.
- Detect TCP and UDP protocols.
- Identify source and destination port numbers.
- Understand DNS query information.
- Perform authorised live packet capture.

## Features

1. **TCP Packet Analysis** – Identifies TCP protocol information and port numbers.
2. **UDP Packet Analysis** – Analyses UDP packets and their port information.
3. **DNS Query Detection** – Identifies DNS queries in sample packets.
4. **IP Address Identification** – Displays source and destination IP addresses.
5. **Packet Size Calculation** – Displays packet size in bytes.
6. **Live Packet Capture** – Captures a limited number of packets from the selected Wi-Fi interface.
7. **Metadata Display** – Displays live packet metadata without printing payload contents.

## Technologies Used

- Python 3.13
- Scapy 2.8.0
- Npcap
- Visual Studio Code
- Windows 11

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
│
├── screenshots/
│   ├── 01_Sample_Packet_Analysis.png
│   └── 02_Live_Packet_Capture.png
│
├── main.py
├── requirements.txt
├── README.md
└── venv/
```

## Installation and Setup

### 1. Install Python

Install Python 3.13 and verify the installation:

```bash
python --version
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate the environment in Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 3. Install Required Library

```bash
pip install -r requirements.txt
```

### 4. Install Npcap

Install Npcap on Windows to enable packet capture through Scapy.

Official website: https://npcap.com/

## How to Run

Open the project folder in Visual Studio Code and activate the virtual environment.

Run:

```bash
python main.py
```

The program first analyses sample TCP, UDP and DNS packets.

To start live packet capture, enter:

```text
yes
```

To skip live capture, enter:

```text
no
```

## Screenshots

### Sample Packet Analysis

![Sample Packet Analysis](./screenshots/01_Sample_Packet_Analysis.png)

### Live Packet Capture

![Live Packet Capture](./screenshots/02_Live_Packet_Capture.png)
## Learning Outcomes

Through this project, I gained practical knowledge of:

- Network packet structure and analysis.
- TCP and UDP protocols.
- IP addressing and port numbers.
- DNS query identification.
- Python programming with Scapy.
- Live network traffic monitoring.

## Security and Ethical Considerations

This project is intended for educational purposes and authorised network monitoring only.

Live capture is limited to a small number of packets from the selected device interface. The live capture function displays metadata only and does not display packet payload contents.

## Internship

**Program:** CodeAlpha Cyber Security Internship  
**Task:** Task 1 – Basic Network Sniffer

**Developed using Python and Scapy.**
