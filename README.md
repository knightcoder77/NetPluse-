<div align="center">

# 🔬 NetPulse — Real-Time Network Traffic Analyzer

**A blazing-fast, byte-level network packet sniffer and deep inspector built in C++ for Windows.**  
*No abstractions. No shortcuts. Raw packets. Real data.*

[![Language](https://img.shields.io/badge/Language-C%2B%2B17-blue?style=for-the-badge&logo=cplusplus)](https://isocpp.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows)](https://www.microsoft.com/windows)
[![Library](https://img.shields.io/badge/Capture-WinPcap%2FNpcap-green?style=for-the-badge)](https://npcap.com/)
[![Threading](https://img.shields.io/badge/Threading-Windows%20Native-red?style=for-the-badge&logo=windows)](https://docs.microsoft.com/en-us/windows/win32/procthread/processes-and-threads)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

</div>

---

## 🧠 What is NetPulse?

**NetPulse** captures every packet flowing through your network adapter and dissects it **layer by layer at the raw byte level** — from Ethernet frames down to TCP/UDP ports. It tells you exactly **which IP addresses and which ports** are consuming your bandwidth, and exports the full report to a CSV file you can open in Excel.

> Think of it as building your own mini-Wireshark — from scratch, in C++, with zero black-box libraries doing the heavy lifting.

---

## ✨ Features

| Feature | Details |
|---|---|
| ⚡ **Hardware-Speed Capture** | Uses `pcap_loop()` with WinPcap/Npcap for zero-copy packet ingestion |
| 🧵 **Native Windows Multithreading** | `CRITICAL_SECTION` + `CONDITION_VARIABLE` — no `std::thread` overhead |
| 🔍 **Deep Packet Inspection** | Manually parses Ethernet → IPv4 → TCP/UDP byte by byte |
| 🌐 **Dynamic IP Header Parsing** | Reads IHL field — handles IP options correctly (not hardcoded 20 bytes) |
| 📊 **Dual Bandwidth Tracking** | Per-IP totals AND per IP+Port+Protocol deep metrics |
| 📁 **CSV Export** | Auto-generates `traffic_log.csv` on Ctrl+C — Excel-ready |
| 🛑 **Graceful Shutdown** | Zero packet loss on exit — drains full queue before generating report |

---

## 🏗️ Architecture — Producer / Consumer Pattern

```
┌─────────────────────────────────────────────────────────┐
│                    MAIN THREAD                          │
│   pcap_loop() ──► packet_handler() ──► push to queue   │
│         [PRODUCER — captures at wire speed]             │
└──────────────────────────┬──────────────────────────────┘
                           │  CRITICAL_SECTION + CONDITION_VARIABLE
                           ▼
┌─────────────────────────────────────────────────────────┐
│                  WORKER THREAD                          │
│   pop from queue ──► Deep Packet Inspection             │
│         [CONSUMER — analyzes without dropping packets]  │
└─────────────────────────────────────────────────────────┘
```

Two threads run in **true parallel**:
- **Thread 1 (Producer):** Only captures — pushes raw bytes to a shared queue instantly
- **Thread 2 (Consumer):** Only analyzes — sleeps when idle, wakes on signal, processes deeply

This separation ensures **zero dropped packets** even under heavy traffic.

---

## 🔍 Deep Packet Inspection — Byte Map

Every packet is parsed manually using raw byte offsets:

```
Ethernet Frame (14 bytes)
───────────────────────────────────────────────────────
 Byte 0–5   : Destination MAC
 Byte 6–11  : Source MAC
 Byte 12–13 : EtherType → 0x0800 = IPv4 ✅ | 0x0806 = ARP ❌

IPv4 Header (dynamic length)
───────────────────────────────────────────────────────
 Byte 14    : Version(4bits) + IHL(4bits) → IHL × 4 = header length
 Byte 23    : Protocol → 6 = TCP | 17 = UDP
 Byte 26–29 : Source IP Address
 Byte 30–33 : Destination IP Address

TCP / UDP Header (at offset 14 + IHL×4)
───────────────────────────────────────────────────────
 Offset +0,+1 : Source Port (Big-Endian 2 bytes)
 Offset +2,+3 : Destination Port (Big-Endian 2 bytes)
```

---

## 🛠️ One Line That Unlocks Everything

```cpp
#define _WIN32_WINNT 0x0600
```

This single define at the top of the file tells the Windows compiler to target **Windows Vista and above**.  
Without it, `CONDITION_VARIABLE` — the synchronization primitive used for thread signaling — **does not exist at compile time**.  
One line. Unlocks the entire modern Windows threading API.

---

## 📦 Prerequisites

- **Windows 10/11** (Vista minimum due to `CONDITION_VARIABLE`)
- **Npcap** (recommended) or **WinPcap** — [Download Npcap](https://npcap.com/#download)
- **MinGW-w64** or **MSVC** C++ compiler
- **Npcap SDK** for header files and `.lib`

---

## 🚀 Build & Run

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/NetPulse.git
cd NetPulse
```

### 2. Compile (MinGW Example)
```bash
g++ -o NetPulse.exe main.cpp \
    -I"C:/npcap-sdk/Include" \
    -L"C:/npcap-sdk/Lib/x64" \
    -lwpcap -lws2_32 \
    -std=c++17 \
    -D_WIN32_WINNT=0x0600
```

### 3. Run as Administrator
```bash
# Right-click → Run as Administrator (required for raw packet access)
NetPulse.exe
```

### 4. Select Your Network Interface
```
Available Network Interfaces:
---------------------------------
1. Intel(R) Wi-Fi 6 AX201
2. Realtek PCIe GbE Family Controller
---------------------------------
Enter the interface number to sniff: 1
```

### 5. Stop & Export Report
```
Press Ctrl+C at any time
→ Drains remaining queue
→ Prints console bandwidth report
→ Saves traffic_log.csv
```

---

## 📊 Output

### Console Report
```
============================================
      NETWORK TRAFFIC ANALYSIS REPORT
============================================
Total Packets Processed : 14823

IP ADDRESS           TOTAL BANDWIDTH
--------------------------------------------
142.250.76.46        892.44 KB        ← Google
172.217.14.78        341.20 KB        ← YouTube
192.168.1.1          124.56 KB        ← Your Router
...
```

### CSV Report (`traffic_log.csv`)
```csv
IP Address,Port,Protocol,Total Bytes Consumed
192.168.1.5,443,TCP,458752
10.0.0.1,53,UDP,2048
142.250.76.46,80,TCP,912384
```
Open in **Excel / Google Sheets** to pivot, filter, and chart your traffic.

---

## 🧵 Threading Deep Dive

```cpp
// Consumer sleeps with ZERO CPU usage when queue is empty
EnterCriticalSection(&queue_mutex);
while (packet_queue.empty() && !stop_capture) {
    SleepConditionVariableCS(&queue_cv, &queue_mutex, INFINITE);
    // ↑ Atomically releases lock AND sleeps
    // Woken instantly when producer calls WakeConditionVariable()
}
```

Why Windows-native over `std::mutex` / `std::condition_variable`?
- **Lower overhead** — direct OS kernel primitives
- **No STL abstraction layer**
- **`CRITICAL_SECTION` is faster** for uncontested locks (spin before sleeping)

---

## 🛑 Graceful Shutdown Flow

```
User presses Ctrl+C
       │
       ▼
consoleHandler() fires
       │
       ├─► stop_capture = true
       ├─► WakeAllConditionVariable()  ← wakes sleeping worker
       └─► pcap_breakloop()            ← stops capture loop
              │
              ▼
       Worker drains remaining queue
              │
              ▼
       WaitForSingleObject() ← main thread waits
              │
              ▼
       Report generated → CSV saved → memory freed
```

---

## 📁 Project Structure

```
NetPulse/
│
├── main.cpp              ← Full source — single file, zero dependencies beyond WinPcap
├── traffic_log.csv       ← Auto-generated on each run (git-ignored)
├── README.md
└── LICENSE
```

---

## ⚠️ Known Limitations

- IPv6, ARP, ICMP packets are currently ignored (IPv4 TCP/UDP only)
- No timestamp per packet (no time-series analysis yet)
- Single consumer thread (queue can grow under extreme traffic bursts)
- Requires admin/elevated privileges for raw socket access

---

## 🗺️ Roadmap

- [ ] IPv6 support
- [ ] Timestamp logging per packet
- [ ] Real-time bandwidth graph (terminal UI)
- [ ] BPF filter support (capture only HTTP, DNS, etc.)
- [ ] Multiple consumer threads for extreme throughput

---

## 🤝 Contributing

Pull requests are welcome. For major changes, open an issue first.  
If this helped you understand networking or C++ threading — drop a ⭐ it means a lot!

---

## 📄 License

MIT License — use it, learn from it, build on it.

---

<div align="center">

**Built with curiosity, C++, and an obsession with understanding how the internet actually works.**

*If Wireshark is the telescope, NetPulse is building the telescope from glass.*

</div>
