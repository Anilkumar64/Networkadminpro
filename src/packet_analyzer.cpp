/*
 * packet_analyzer.cpp
 * -------------------
 * Live packet capture using libpcap.
 * Classifies each frame by protocol and detects SYN-flood conditions
 * (>100 SYN packets per second from the same source IP).
 *
 * Requires root privileges and libpcap installed.
 */

#include "packet_analyzer.h"

#include <iostream>
#include <iomanip>
#include <string>
#include <map>
#include <csignal>
#include <cstring>
#include <thread>
#include <chrono>
#include <atomic>

#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/if_arp.h>

namespace NetAdmin {

// ── Global state shared between libpcap callback and display loop ────────────
static PacketStats  g_stats;
static std::map<std::string, int> g_synCount;   // src-IP → SYN count/sec
static std::atomic<bool> g_running{false};

// ── Protocol name helper ─────────────────────────────────────────────────────
static const char* protoName(Protocol p) {
    switch (p) {
        case Protocol::TCP:   return "TCP";
        case Protocol::UDP:   return "UDP";
        case Protocol::ICMP:  return "ICMP";
        case Protocol::ARP:   return "ARP";
        case Protocol::DNS:   return "DNS";
        default:              return "OTHER";
    }
}

// ── packetCallback ────────────────────────────────────────────────────────────
/**
 * @brief libpcap per-packet callback. Classifies each frame and
 *        updates global statistics. Detects SYN floods.
 * @param userData  Unused (nullptr)
 * @param header    libpcap packet metadata (length, timestamp)
 * @param packet    Raw packet bytes starting at Ethernet frame
 */
void PacketAnalyzer::packetCallback(u_char* /*userData*/,
                                    const struct pcap_pkthdr* header,
                                    const u_char* packet) {
    ++g_stats.totalPackets;
    g_stats.totalBytes += header->len;

    if (header->len < sizeof(struct ether_header)) return;

    const auto* eth = reinterpret_cast<const struct ether_header*>(packet);
    uint16_t ethType = ntohs(eth->ether_type);

    if (ethType == ETHERTYPE_ARP) {
        ++g_stats.counts[Protocol::ARP];
        return;
    }

    if (ethType != ETHERTYPE_IP) {
        ++g_stats.counts[Protocol::OTHER];
        return;
    }

    // IPv4
    const auto* iph = reinterpret_cast<const struct iphdr*>(
        packet + sizeof(struct ether_header));
    size_t ipHdrLen = iph->ihl * 4u;

    char srcBuf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &iph->saddr, srcBuf, sizeof(srcBuf));
    std::string srcIp(srcBuf);

    switch (iph->protocol) {
        case IPPROTO_TCP: {
            const auto* tcph = reinterpret_cast<const struct tcphdr*>(
                packet + sizeof(struct ether_header) + ipHdrLen);

            // Detect SYN flood
            if (tcph->syn && !tcph->ack) {
                ++g_synCount[srcIp];
                if (g_synCount[srcIp] > 100) {
                    std::cout << "\n[!] SYN FLOOD DETECTED from "
                              << srcIp << " ("
                              << g_synCount[srcIp]
                              << " SYNs/sec)\n";
                }
            }

            // Classify DNS (port 53 over TCP)
            if (ntohs(tcph->dest) == 53 || ntohs(tcph->source) == 53)
                ++g_stats.counts[Protocol::DNS];
            else
                ++g_stats.counts[Protocol::TCP];
            break;
        }
        case IPPROTO_UDP: {
            const auto* udph = reinterpret_cast<const struct udphdr*>(
                packet + sizeof(struct ether_header) + ipHdrLen);
            if (ntohs(udph->dest) == 53 || ntohs(udph->source) == 53)
                ++g_stats.counts[Protocol::DNS];
            else
                ++g_stats.counts[Protocol::UDP];
            break;
        }
        case IPPROTO_ICMP:
            ++g_stats.counts[Protocol::ICMP];
            break;
        default:
            ++g_stats.counts[Protocol::OTHER];
    }
}

// ── printStats ────────────────────────────────────────────────────────────────
/**
 * @brief Print a formatted protocol breakdown table to stdout.
 *        Called every 2 seconds from the display thread.
 */
void PacketAnalyzer::printStats() const {
    // Move cursor up to overwrite previous output (simple terminal trick)
    static bool firstPrint = true;
    if (!firstPrint) {
        // 10 lines: header + 7 protocols + total + blank
        std::cout << "\033[10A";
    }
    firstPrint = false;

    auto row = [&](const char* name, long long count) {
        double pct = g_stats.totalPackets > 0
                   ? 100.0 * count / g_stats.totalPackets : 0.0;
        std::cout << "| " << std::left  << std::setw(8) << name
                  << " | " << std::right << std::setw(10) << count
                  << " | " << std::setw(6) << std::fixed
                  << std::setprecision(1) << pct << "% |\n";
    };

    std::cout << "+----------+------------+--------+\n"
              << "| Protocol |   Packets  |   %    |\n"
              << "+----------+------------+--------+\n";

    for (auto proto : {Protocol::TCP, Protocol::UDP, Protocol::ICMP,
                       Protocol::ARP, Protocol::DNS, Protocol::OTHER}) {
        long long cnt = 0;
        auto it = g_stats.counts.find(proto);
        if (it != g_stats.counts.end()) cnt = it->second;
        row(protoName(proto), cnt);
    }

    std::cout << "+----------+------------+--------+\n"
              << "  Total: " << g_stats.totalPackets
              << " pkts  |  " << g_stats.totalBytes << " bytes\n\n";
}

// ── startCapture ─────────────────────────────────────────────────────────────
/**
 * @brief Open libpcap on @p iface and capture packets until Ctrl-C.
 *        A secondary thread refreshes the stat display every 2 s.
 * @param iface  Interface name, e.g. "eth0"
 */
void PacketAnalyzer::startCapture(const std::string& iface) {
    char errbuf[PCAP_ERRBUF_SIZE];

    handle_ = pcap_open_live(iface.c_str(),
                             65535,  // snaplen
                             1,      // promiscuous
                             100,    // read timeout ms
                             errbuf);
    if (!handle_) {
        std::cerr << "[!] pcap_open_live failed: " << errbuf << "\n";
        std::cerr << "[!] Check that the interface exists and you are root.\n";
        return;
    }

    g_running = true;

    // Display refresh thread
    std::thread displayThread([this]() {
        while (g_running) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            if (g_running) printStats();
            // Reset SYN-flood counters every second
            g_synCount.clear();
        }
    });

    std::cout << "[*] Capturing on " << iface
              << " — press Ctrl-C to stop\n\n";

    pcap_loop(handle_, 0, packetCallback, nullptr);

    g_running = false;
    displayThread.join();
    pcap_close(handle_);
    handle_ = nullptr;
}

// ── detectSynFlood ────────────────────────────────────────────────────────────
/**
 * @brief Check whether @p srcIp has exceeded the SYN flood threshold.
 * @param srcIp  Source IP string
 * @return       true if SYN count exceeds SYN_FLOOD_THRESHOLD
 */
bool PacketAnalyzer::detectSynFlood(const std::string& srcIp) const {
    auto it = g_synCount.find(srcIp);
    return it != g_synCount.end() && it->second > SYN_FLOOD_THRESHOLD;
}

} // namespace NetAdmin
