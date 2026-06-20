# NetPluse-
C++ real-time network packet sniffer for Windows. Manually parses Ethernet→IPv4→TCP/UDP layer by layer using WinPcap/Npcap — no high-level libraries. Producer-Consumer threading with Windows native CRITICAL_SECTION + CONDITION_VARIABLE. Tracks per-IP and per-port bandwidth. Exports CSV on Ctrl+C.
