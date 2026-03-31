# NetAdmin Pro — Network Administration Toolkit

A terminal-based C++17 network administration toolkit for Linux combining
10 modules into one unified CLI application.

---

## Features

| # | Module | Key Technology |
|---|--------|----------------|
| 1 | **Network Scanner** | Raw ICMP sockets, multi-threaded TCP port scan |
| 2 | **Packet Analyzer** | libpcap live capture, SYN flood detection |
| 3 | **Firewall Manager** | iptables rule builder with persistence |
| 4 | **DHCP Monitor** | Raw UDP sniffing, rogue server detection |
| 5 | **DNS Resolver** | A/AAAA/MX/NS/PTR lookups, response timing |
| 6 | **SNMP Poller** | net-snmp OID polling, ncurses dashboard |
| 7 | **Bandwidth Monitor** | /proc/net/dev, live ncurses ASCII bar chart |
| 8 | **VPN Checker** | TCP latency, tun/tap detection, DNS leak test |
| 9 | **Vulnerability Scanner** | Banner grabbing, risk classification, CSV export |
| 10 | **Report Generator** | Session aggregation, plain-text + CSV output |

---

## Requirements

- Ubuntu 22.04+ (or any modern Linux with GCC 11+)
- CMake 3.16+
- Root privileges (raw sockets, pcap, iptables)

---

## Install Dependencies

```bash
sudo apt update
sudo apt install -y \
    build-essential cmake \
    libpcap-dev \
    libsnmp-dev \
    libcurl4-openssl-dev \
    libncurses-dev
```

---

## Build

```bash
git clone <repo-url> NetAdminPro
cd NetAdminPro

mkdir build && cd build
cmake ..
make -j$(nproc)
```

The binary is produced at `build/netadmin`.

---

## Run

```bash
# Root is required for raw sockets, pcap, and iptables
sudo ./netadmin
```

---

## Module Quick Reference

### 1. Network Scanner
```
Input  : IP range, e.g.  192.168.1.1-254
Output : Table of live hosts with open ports
```

### 2. Packet Analyzer
```
Input  : Interface name, e.g.  eth0
Output : Live protocol breakdown, SYN flood alerts
         Press Ctrl-C to stop
```

### 3. Firewall Manager
```
Interactive menu:
  [1] Allow IP    [2] Block IP
  [3] Allow Port  [4] Block Port
  [5] List Rules  [6] Flush All
Rules persisted to /etc/netadmin/rules.conf
```

### 4. DHCP Monitor
```
Input  : Interface name, e.g.  eth0
Output : DHCP lease table, rogue server alerts
         Press Ctrl-C to stop
```

### 5. DNS Resolver
```
Input  : Domain name, e.g.  example.com
Output : A / AAAA / MX / NS / PTR records + response time
```

### 6. SNMP Poller
```
Input  : Device IP + community string (default: public)
Output : ncurses health dashboard (CPU, memory, uptime)
         Alerts at CPU > 80% or memory > 90%
         Press Ctrl-C to exit
```

### 7. Bandwidth Monitor
```
Input  : Interface name, e.g.  eth0
Output : Live RX/TX bar chart (ncurses)
         Press q or Ctrl-C to exit
```

### 8. VPN Checker
```
Input  : VPN server IP + port
Output : TCP reachability, latency, tunnel interface, DNS leak status
```

### 9. Vulnerability Scanner
```
Input  : Target IP
Output : Risk table (port / service / risk level / banner)
         CSV exported to scan_report_YYYYMMDD.csv
```

### 10. Report Generator
```
Input  : (uses all data collected in current session)
Output : netadmin_report_YYYYMMDD_HHMMSS.txt
         netadmin_report_YYYYMMDD_HHMMSS_vulns.csv
```

---

## Project Structure

```
NetAdminPro/
├── CMakeLists.txt
├── README.md
├── main.cpp
├── include/
│   ├── network_scanner.h
│   ├── packet_analyzer.h
│   ├── firewall_manager.h
│   ├── dhcp_monitor.h
│   ├── dns_resolver.h
│   ├── snmp_poller.h
│   ├── bandwidth_monitor.h
│   ├── vpn_checker.h
│   ├── vuln_scanner.h
│   └── report_generator.h
└── src/
    ├── network_scanner.cpp
    ├── packet_analyzer.cpp
    ├── firewall_manager.cpp
    ├── dhcp_monitor.cpp
    ├── dns_resolver.cpp
    ├── snmp_poller.cpp
    ├── bandwidth_monitor.cpp
    ├── vpn_checker.cpp
    ├── vuln_scanner.cpp
    └── report_generator.cpp
```

---

## Resume Description

> Built a 3000-line C++17 terminal-based network administration toolkit
> covering packet capture (libpcap), SNMP monitoring (net-snmp), live
> bandwidth graphs (ncurses), vulnerability scanning with banner grabbing,
> and iptables firewall management — runs on Linux with raw POSIX sockets
> and multi-threaded scanning via pthreads.

**Skills demonstrated:** C++17, POSIX sockets, libpcap, net-snmp, ncurses,
pthread, CMake, Linux systems programming, network protocols (ICMP/TCP/UDP/
DNS/DHCP/SNMP), iptables, /proc filesystem.

---

## Notes

- All modules that use raw sockets or pcap **require root**.
- The Firewall Manager writes to `/etc/netadmin/` — ensure the directory
  is writable or the binary is run as root.
- The SNMP Poller expects SNMPv2c and UCD-SNMP MIB OIDs; your target device
  must have an SNMP agent running and allow your host's community string.
- The Vulnerability Scanner is for **authorised testing only**.
  Never scan hosts you do not own or have permission to test.
