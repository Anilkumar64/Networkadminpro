#pragma once
/*
 * dhcp_monitor.h
 * --------------
 * Declares the DhcpMonitor class.
 * Sniffs UDP port 67/68 with raw sockets to log DHCP handshakes
 * and detect rogue DHCP servers.
 */

#include <string>
#include <vector>
#include <map>
#include <cstdint>

namespace NetAdmin {

/// Represents one observed DHCP lease assignment.
struct DhcpLease {
    std::string macAddr;
    std::string assignedIp;
    std::string serverIp;
    uint32_t    leaseTimeSec{0};
    std::string messageType; ///< DISCOVER / OFFER / REQUEST / ACK
};

class DhcpMonitor {
public:
    /**
     * @brief Start monitoring DHCP traffic on @p iface.
     *        Blocks until the user sends SIGINT.
     * @param iface  Network interface name, e.g. "eth0"
     */
    void startMonitor(const std::string& iface);

    /**
     * @brief Print the captured lease table to stdout.
     */
    void printLeases() const;

private:
    std::vector<DhcpLease> leases_;
    std::map<std::string, int> serverOfferCount_; ///< IP → offer count

    /// Parse a raw UDP payload as a DHCP packet.
    bool parseDhcpPacket(const uint8_t* data, size_t len, DhcpLease& out);

    /// Check whether multiple different IPs have sent OFFERs.
    void checkRogueDhcp() const;

    /// Format a 6-byte MAC array into "AA:BB:CC:DD:EE:FF".
    std::string formatMac(const uint8_t* mac) const;

    static constexpr int DHCP_SERVER_PORT = 67;
    static constexpr int DHCP_CLIENT_PORT = 68;
};

} // namespace NetAdmin
