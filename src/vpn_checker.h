#pragma once
/*
 * vpn_checker.h
 * -------------
 * Declares the VpnChecker class.
 * Tests TCP connectivity to a VPN endpoint, checks for tunnel
 * interfaces, measures latency, and detects DNS leaks.
 */

#include <string>
#include <chrono>

namespace NetAdmin {

/// Full VPN status report.
struct VpnStatus {
    std::string endpointIp;
    int         endpointPort{0};
    bool        tcpReachable{false};
    bool        tunInterfaceUp{false};
    std::chrono::milliseconds latency{-1};
    bool        dnsLeakDetected{false};
    std::string directDnsServer;
    std::string vpnDnsServer;
};

class VpnChecker {
public:
    /**
     * @brief Run all VPN checks and return a status report.
     * @param ip    VPN server IP address
     * @param port  VPN server port (e.g. 1194 for OpenVPN)
     * @return      Populated VpnStatus struct
     */
    VpnStatus check(const std::string& ip, int port);

    /**
     * @brief Print the status report to stdout.
     * @param status  Output of check()
     */
    void printStatus(const VpnStatus& status) const;

private:
    /// TCP-connect test; returns true if port is open.
    bool testTcpConnect(const std::string& ip, int port,
                        std::chrono::milliseconds& latency) const;

    /// Check whether tun0 or tap0 appears in /proc/net/dev.
    bool checkTunInterface() const;

    /// Resolve a test domain both directly and through the VPN interface.
    void checkDnsLeak(VpnStatus& status) const;
};

} // namespace NetAdmin
