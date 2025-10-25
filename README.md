# SDN Firewall Controller

A custom **Software-Defined Networking (SDN)** firewall implemented using the **POX controller** and **OpenFlow 1.3**.  
This project builds a programmable firewall that applies traffic rules dynamically across a simulated Mininet topology.

---

## Overview
The controller script, written in Python for POX, applies a set of OpenFlow rules to manage and restrict traffic between simulated devices — including a laptop, server, fridge, and lights.  
By defining rules for ARP, ICMP, TCP, and UDP traffic, the firewall enforces selective connectivity between hosts and blocks all unauthorized communication.

The lab demonstrates how SDN separates the **control plane** (logic) from the **data plane** (forwarding), giving developers full control over network behavior.

---

## Features
- Full POX controller integration with Mininet
- Implements custom firewall rules using flow modification messages
- Supports **idle_timeout** and **hard_timeout** for rule expiry
- Differentiates **TCP**, **UDP**, **ICMP**, and **ARP** traffic
- Uses **packet flooding** and **flow installation** where appropriate
- Blocks unauthorized access by default (“default deny” policy)

---

## Firewall Rules Summary

| # | Source | Destination | Protocol | Action | Description |
|---|----------|--------------|-----------|----------|--------------|
| 1 | any | any | ARP | accept | Enables ARP for connectivity |
| 2 | any | any | ICMP | accept | Allows ping between all devices |
| 3 | laptop | server | TCP | accept | Web traffic from laptop to server |
| 4 | server | laptop | TCP | accept | Web traffic response |
| 5 | laptop | lights | TCP | accept | IoT control via TCP |
| 6 | lights | laptop | TCP | accept | IoT TCP acknowledgment |
| 7 | laptop | fridge | UDP | accept | IoT communication via UDP |
| 8 | laptop | server | UDP | accept | Server management via UDP |
| 9 | any | any | any | drop | Default deny rule |
| 10 | any | server | ICMP | drop | Protection against ping flood (DoS) |

---

## Implementation Details

### Controller
The `mlache.lab5controller.py` script:
- Connects to all switches and installs flow rules at startup.
- Defines functions for:
  - **accept()** – forwards packets and installs corresponding rules.  
  - **drop()** – drops packets by sending a flow modification with `ofp_flow_mod` and timeouts.
- Uses `idle_timeout = 45` seconds and `hard_timeout = 600` seconds.
- Handles packet-in events dynamically via `launch()` and `PacketIn` handlers.
- Uses flood forwarding for unknown destinations during learning.

### Topology
- **Switches:** s1 (core), s2–s4 (access)
- **Hosts:** laptop, server, lights, fridge  
  - laptop: 10.1.1.x  
  - server: 10.1.2.x  
  - lights: 10.1.3.x  
  - fridge: 10.1.4.x  

---

## Tests and Results

### **1. Connectivity (Pingall)**
All devices reach each other with zero packet loss.  
✅ Verified that ARP and ICMP rules (Rules 1–2) function correctly.

### **2. Iperf TCP**
| Test | Result |
|------|---------|
| Server ↔ Laptop | PASS |
| Laptop ↔ Lights | PASS |
| Fridge ↔ Server | FAIL (blocked as expected) |
| Server ↔ Lights | FAIL (blocked as expected) |

### **3. Traceroute**
| Protocol | Link | Result |
|-----------|------|---------|
| ICMP | Server → Lights | PASS |
| UDP | Laptop → Server | PASS |
| UDP | Server → Laptop | PASS |
| UDP | Laptop → Fridge | PASS |

### **4. DoS (Ping Flood)**
When running `ping -f server`, the firewall successfully blocked excessive ICMP traffic to the server, confirming DoS mitigation through the new rule.

---

## Commands Used
Start POX Controller:
```bash
sudo ~/pox/pox.py log.level --packet=WARN misc.mlache.lab5controller