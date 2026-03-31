#pragma once
/*
 * network_scanner.h
 * -----------------
 * Declares the NetworkScanner class.
 * Performs multi-threaded ICMP ping sweeps and TCP port scans
 * across a user-supplied IPv4 range.
 */

#include <string>
#include <vector>
#include <map>

namespace NetAdmin {

/// Holds the result of scanning a single host.
struct ScanResult {
    std::string ip;
    std::string hostname;
    std::vector<int> openPorts;
    bool isAlive{false};
};

class NetworkScanner {
public:
    /**
     * @brief Parse "192.168.1.1-254" into individual IP strings.
     * @param range  IP range string, e.g. "192.168.1.1-254"
     * @return       Vector of fully-qualified IP address strings
     */
    std::vector<std::string> parseRange(const std::string& range);

    /**
     * @brief Run the full scan: ping sweep + TCP port check.
     * @param range  IP range string
     * @param ports  TCP ports to probe (default set if empty)
     * @return       Vector of ScanResult for every host
     */
    std::vector<ScanResult> scan(const std::string& range,
                                 const std::vector<int>& ports = {});

    /**
     * @brief Pretty-print results to stdout as an ASCII table.
     * @param results  Output from scan()
     */
    void printResults(const std::vector<ScanResult>& results) const;

private:
    /// ICMP ping a single IP; returns true if it responds.
    bool pingHost(const std::string& ip) const;

    /// TCP-connect probe a single port; returns true if open.
    bool probePort(const std::string& ip, int port) const;

    /// Reverse-DNS lookup; returns hostname or empty string.
    std::string resolveHostname(const std::string& ip) const;

    /// Worker function executed by each scanning thread.
    void scanWorker(const std::vector<std::string>& ips,
                    const std::vector<int>& ports,
                    std::vector<ScanResult>& results,
                    int startIdx, int endIdx) const;

    static constexpr int DEFAULT_TIMEOUT_MS = 500;
    static constexpr int THREAD_COUNT       = 16;
    static const std::vector<int> DEFAULT_PORTS;
};

} // namespace NetAdmin
