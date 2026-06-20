#define _WIN32_WINNT 0x0600 // Force modern Windows API to unlock CONDITION_VARIABLE

#include <iostream>
#include <string>
#include <map>
#include <iomanip>
#include <queue>
#include <vector>
#include <fstream>
#include <winsock2.h> 
#include <ws2tcpip.h>
#include <pcap.h>
#include <windows.h> // This gives us access to native Windows Kernel Threads

// --- PHASE 3: NATIVE WINDOWS MULTI-THREADING STATE ---
struct RawPacket {
    std::vector<u_char> data;
    int length;
};

std::queue<RawPacket> packet_queue;

// Using Windows Native Synchronization primitives
CRITICAL_SECTION queue_mutex;
CONDITION_VARIABLE queue_cv;
bool stop_capture = false;

// --- THE ANALYZER STATE ---
std::map<std::string, long long> ip_bandwidth;
std::map<std::string, long long> detailed_bandwidth;

long long total_packets_captured = 0;
pcap_t *global_adhandle = nullptr;

// --- GRACEFUL SHUTDOWN (Ctrl+C Handler) ---
BOOL WINAPI consoleHandler(DWORD signal) {
    if (signal == CTRL_C_EVENT) {
        if (global_adhandle != nullptr) {
            std::cout << "\n[!] Stopping capture... saving data and generating report.\n";
            stop_capture = true;
            WakeAllConditionVariable(&queue_cv); // Wake up the worker thread to finish
            pcap_breakloop(global_adhandle);
        }
        return TRUE;
    }
    return FALSE;
}

// --- PHASE 1 (PRODUCER): HIGH-SPEED CAPTURE ---
void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data) {
    RawPacket rp;
    rp.length = header->len;
    rp.data.assign(pkt_data, pkt_data + header->caplen);

    // Native Windows Lock
    EnterCriticalSection(&queue_mutex);
    packet_queue.push(rp);
    LeaveCriticalSection(&queue_mutex);

    WakeConditionVariable(&queue_cv); // Tell the worker thread a packet is ready
}

// --- PHASE 2 & 4 (CONSUMER): DEEP PACKET INSPECTION ---
// Note: Changed to DWORD WINAPI to match Windows Threading requirements
DWORD WINAPI packet_analyzer_worker(LPVOID lpParam) {
    while (true) {
        RawPacket rp;
        
        // Native Windows Wait and Lock
        EnterCriticalSection(&queue_mutex);
        while (packet_queue.empty() && !stop_capture) {
            SleepConditionVariableCS(&queue_cv, &queue_mutex, INFINITE);
        }
        
        if (stop_capture && packet_queue.empty()) {
            LeaveCriticalSection(&queue_mutex);
            break; // Exit thread when done
        }
        
        rp = packet_queue.front();
        packet_queue.pop();
        LeaveCriticalSection(&queue_mutex);

        total_packets_captured++;
        if (rp.length < 34) continue;

        const u_char* data = rp.data.data();

        // Verify it is IPv4 (EtherType 0x0800)
        if (data[12] == 0x08 && data[13] == 0x00) {
            
            // Calculate dynamic IP header length (IHL)
            int ip_header_len = (data[14] & 0x0F) * 4;

            // Extract IPs
            char src_ip[16], dst_ip[16];
            snprintf(src_ip, sizeof(src_ip), "%d.%d.%d.%d", data[26], data[27], data[28], data[29]);
            snprintf(dst_ip, sizeof(dst_ip), "%d.%d.%d.%d", data[30], data[31], data[32], data[33]);

            ip_bandwidth[std::string(src_ip)] += rp.length;
            ip_bandwidth[std::string(dst_ip)] += rp.length;

            // Extract Protocol & Ports
            int protocol = data[23];
            std::string proto_str = "OTHER";
            int src_port = 0, dst_port = 0;

            int transport_offset = 14 + ip_header_len;

            // Ensure the packet is large enough to contain port headers
            if (rp.length >= transport_offset + 4) {
                if (protocol == 6) { // TCP
                    proto_str = "TCP";
                    src_port = (data[transport_offset] << 8) | data[transport_offset + 1];
                    dst_port = (data[transport_offset + 2] << 8) | data[transport_offset + 3];
                } 
                else if (protocol == 17) { // UDP
                    proto_str = "UDP";
                    src_port = (data[transport_offset] << 8) | data[transport_offset + 1];
                    dst_port = (data[transport_offset + 2] << 8) | data[transport_offset + 3];
                }
            }

            // If it's a known transport layer, log the deep metrics
            if (src_port != 0 && dst_port != 0) {
                std::string src_key = std::string(src_ip) + "," + std::to_string(src_port) + "," + proto_str;
                std::string dst_key = std::string(dst_ip) + "," + std::to_string(dst_port) + "," + proto_str;
                
                detailed_bandwidth[src_key] += rp.length;
                detailed_bandwidth[dst_key] += rp.length;
            }
        }
    }
    return 0;
}

int main() {
    SetConsoleCtrlHandler(consoleHandler, TRUE);
    
    // Initialize Windows Synchronization Primitives
    InitializeCriticalSection(&queue_mutex);
    InitializeConditionVariable(&queue_cv);

    pcap_if_t *alldevs;
    pcap_if_t *d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int choice;

    if (pcap_findalldevs(&alldevs, errbuf) == -1) return 1;

    std::cout << "Available Network Interfaces:\n---------------------------------\n";
    int i = 0;
    for(d = alldevs; d != nullptr; d = d->next) {
        std::cout << ++i << ". " << (d->description ? d->description : d->name) << "\n";
    }

    std::cout << "---------------------------------\nEnter the interface number to sniff: ";
    std::cin >> choice;

    d = alldevs;
    for(int j = 0; j < choice - 1; j++) d = d->next;

    std::cout << "\n[+] Traffic Analyzer Engine Started on: " << (d->description ? d->description : d->name) << "\n";
    std::cout << "[+] Windows Native Multithreading Active. Sniffing at hardware speeds...\n";
    std::cout << "[!] Press Ctrl+C to stop capture and export CSV report.\n\n";

    if ((global_adhandle = pcap_open_live(d->name, 65536, 1, 1000, errbuf)) == nullptr) {
        pcap_freealldevs(alldevs);
        return 1;
    }

    // Launch the Consumer Worker using Windows CreateThread
    HANDLE analyzer_thread = CreateThread(NULL, 0, packet_analyzer_worker, NULL, 0, NULL);

    // Start the Producer Capture Loop (Blocks here until Ctrl+C)
    pcap_loop(global_adhandle, 0, packet_handler, nullptr);

    // Wait for the worker thread to finish safely
    WaitForSingleObject(analyzer_thread, INFINITE);
    CloseHandle(analyzer_thread);

    // Clean up memory locks
    DeleteCriticalSection(&queue_mutex);

    // --- PHASE 5: EXPORT TO CSV & CONSOLE REPORTING ---
    std::cout << "\n============================================\n";
    std::cout << "      NETWORK TRAFFIC ANALYSIS REPORT       \n";
    std::cout << "============================================\n";
    std::cout << "Total Packets Processed : " << total_packets_captured << "\n\n";
    
    std::cout << std::left << std::setw(20) << "IP ADDRESS" << "TOTAL BANDWIDTH\n";
    std::cout << "--------------------------------------------\n";
    for (const auto& pair : ip_bandwidth) {
        double kb = pair.second / 1024.0;
        if (kb > 10.0) { 
            std::cout << std::left << std::setw(20) << pair.first 
                      << std::fixed << std::setprecision(2) << kb << " KB\n";
        }
    }

    // Export Deep Metrics to CSV
    std::ofstream csv_file("traffic_log.csv");
    if (csv_file.is_open()) {
        csv_file << "IP Address,Port,Protocol,Total Bytes Consumed\n";
        for (const auto& pair : detailed_bandwidth) {
            csv_file << pair.first << "," << pair.second << "\n";
        }
        csv_file.close();
        std::cout << "\n[SUCCESS] Deep inspection data saved to 'traffic_log.csv'.\n";
        std::cout << "          (Open this file in Excel to view port-level traffic)\n";
    } else {
        std::cerr << "\n[ERROR] Could not create CSV file.\n";
    }

    std::cout << "============================================\n";

    pcap_close(global_adhandle);
    pcap_freealldevs(alldevs);
    return 0;
}