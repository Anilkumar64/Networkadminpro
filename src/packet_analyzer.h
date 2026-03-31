#pragma once
/*
 * packet_analyzer.h
 * -----------------
 * Declares the PacketAnalyzer class.
 * Uses libpcap to capture live packets on a chosen interface,
 * classifies them by protocol, and detects SYN floods.
 */

#include <string>
#include <map>
#include <atomic>
#include <pcap.h>

namespace NetAdmin {

/// Protocol categories tracked by the analyzer.
enum class Protocol { TCP, UDP, ICMP, ARP, DNS, OTHER };

/// Aggregated statistics updated in real time.
struct PacketStats {
    std::map<Protocol, long long> counts;
    long long totalPackets{0};
    long long totalBytes{0};
};

class PacketAnalyzer {
public:
    /**
     * @brief Start live capture on the given interface.
     *        Blocks until the user presses Ctrl-C.
     * @param iface  Interface name, e.g. "eth0"
     */
    void startCapture(const std::string& iface);

    /**
     * @brief Print a live-updating protocol breakdown table.
     *        Called every 2 seconds inside startCapture().
     */
    void printStats() const;

    /// Static libpcap callback; classifies each raw packet.
    static void packetCallback(u_char* userData,
                               const struct pcap_pkthdr* header,
                               const u_char* packet);

private:
    PacketStats stats_;
    std::atomic<bool> running_{false};
    pcap_t* handle_{nullptr};

    /// Detect if packets from @p srcIp constitute a SYN flood.
    bool detectSynFlood(const std::string& srcIp) const;

    std::map<std::string, int> synCountPerIp_;
    static constexpr int SYN_FLOOD_THRESHOLD = 100;
};

} // namespace NetAdmin
