/*
 * dhcp_monitor.cpp
 * ----------------
 * Sniffs DHCP traffic via a raw UDP socket bound to port 67.
 * Parses DHCP option fields to identify message type, server ID,
 * and lease time. Flags rogue DHCP servers when multiple IPs
 * issue OFFER messages.
 *
 * Requires root privileges.
 */

#include "dhcp_monitor.h"

#include <iostream>
#include <iomanip>
#include <cstring>
#include <csignal>
#include <sstream>

#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>

namespace NetAdmin {

// ── DHCP packet structures ────────────────────────────────────────────────────

/// Minimal BOOTP/DHCP header (236 bytes fixed + options)
struct DhcpHeader {
    uint8_t  op;        ///< 1=BOOTREQUEST, 2=BOOTREPLY
    uint8_t  htype;     ///< hardware type (1 = Ethernet)
    uint8_t  hlen;      ///< hardware address length (6 for MAC)
    uint8_t  hops;
    uint32_t xid;       ///< transaction ID
    uint16_t secs;
    uint16_t flags;
    uint32_t ciaddr;    ///< client IP
    uint32_t yiaddr;    ///< your (assigned) IP
    uint32_t siaddr;    ///< server IP
    uint32_t giaddr;    ///< relay agent IP
    uint8_t  chaddr[16];///< client hardware address
    uint8_t  sname[64];
    uint8_t  file[128];
    uint32_t magic;     ///< 0x63825363 = DHCP magic cookie
};

static constexpr uint32_t DHCP_MAGIC = 0x63825363;

// DHCP message type option values
static constexpr uint8_t DHCPDISCOVER = 1;
static constexpr uint8_t DHCPOFFER    = 2;
static constexpr uint8_t DHCPREQUEST  = 3;
static constexpr uint8_t DHCPACK      = 5;

static volatile bool g_dhcpRunning = true;

static void dhcpSigHandler(int) { g_dhcpRunning = false; }

// ── formatMac ────────────────────────────────────────────────────────────────
/**
 * @brief Format 6 raw MAC bytes into "AA:BB:CC:DD:EE:FF".
 * @param mac  Pointer to 6 bytes
 * @return     Formatted MAC string
 */
std::string DhcpMonitor::formatMac(const uint8_t* mac) const {
    char buf[18];
    snprintf(buf, sizeof(buf),
             "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

// ── parseDhcpPacket ───────────────────────────────────────────────────────────
/**
 * @brief Parse a raw UDP payload as a DHCP packet.
 * @param data  Pointer to raw UDP payload
 * @param len   Length of payload in bytes
 * @param out   Output DhcpLease struct to populate
 * @return      true if parsing succeeded and magic cookie matched
 */
bool DhcpMonitor::parseDhcpPacket(const uint8_t* data, size_t len,
                                   DhcpLease& out) {
    if (len < sizeof(DhcpHeader)) return false;

    const auto* hdr = reinterpret_cast<const DhcpHeader*>(data);

    // Verify DHCP magic cookie
    if (ntohl(hdr->magic) != DHCP_MAGIC) return false;

    // Extract client MAC
    out.macAddr   = formatMac(hdr->chaddr);

    // Extract assigned and server IPs
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &hdr->yiaddr, buf, sizeof(buf));
    out.assignedIp = buf;
    inet_ntop(AF_INET, &hdr->siaddr, buf, sizeof(buf));
    out.serverIp   = buf;

    // Parse DHCP options (TLV after the fixed 236-byte header + 4-byte cookie)
    size_t offset = sizeof(DhcpHeader);
    while (offset + 1 < len) {
        uint8_t optType = data[offset++];
        if (optType == 255) break; // END option
        if (optType == 0)  continue; // PAD
        if (offset >= len) break;
        uint8_t optLen = data[offset++];
        if (offset + optLen > len) break;

        switch (optType) {
            case 53: { // DHCP Message Type
                uint8_t mtype = data[offset];
                switch (mtype) {
                    case DHCPDISCOVER: out.messageType = "DISCOVER"; break;
                    case DHCPOFFER:    out.messageType = "OFFER";    break;
                    case DHCPREQUEST:  out.messageType = "REQUEST";  break;
                    case DHCPACK:      out.messageType = "ACK";      break;
                    default:           out.messageType = "OTHER";
                }
                break;
            }
            case 54: { // DHCP Server Identifier
                if (optLen == 4) {
                    char sipBuf[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, data + offset, sipBuf, sizeof(sipBuf));
                    out.serverIp = sipBuf;
                }
                break;
            }
            case 51: { // IP Address Lease Time
                if (optLen == 4) {
                    out.leaseTimeSec =
                        (data[offset]     << 24) |
                        (data[offset + 1] << 16) |
                        (data[offset + 2] <<  8) |
                         data[offset + 3];
                }
                break;
            }
        }
        offset += optLen;
    }
    return true;
}

// ── checkRogueDhcp ────────────────────────────────────────────────────────────
/**
 * @brief Warn if more than one server IP has issued OFFER messages.
 */
void DhcpMonitor::checkRogueDhcp() const {
    if (serverOfferCount_.size() > 1) {
        std::cout << "\n[!!!] ROGUE DHCP SERVER DETECTED!\n"
                  << "      Multiple servers are issuing OFFER messages:\n";
        for (const auto& [ip, cnt] : serverOfferCount_) {
            std::cout << "       - " << ip << " (" << cnt << " offers)\n";
        }
    }
}

// ── printLeases ───────────────────────────────────────────────────────────────
/**
 * @brief Print the captured lease table as an ASCII table.
 */
void DhcpMonitor::printLeases() const {
    const int W_MAC  = 20;
    const int W_IP   = 18;
    const int W_SRV  = 18;
    const int W_LEAS = 12;
    const int W_TYPE = 10;

    auto line = [&]() {
        std::cout << '+' << std::string(W_MAC,  '-')
                  << '+' << std::string(W_IP,   '-')
                  << '+' << std::string(W_SRV,  '-')
                  << '+' << std::string(W_LEAS, '-')
                  << '+' << std::string(W_TYPE, '-') << "+\n";
    };

    line();
    std::cout << '|' << std::left
              << std::setw(W_MAC)  << " MAC Address"
              << '|' << std::setw(W_IP)   << " Assigned IP"
              << '|' << std::setw(W_SRV)  << " Server IP"
              << '|' << std::setw(W_LEAS) << " Lease (s)"
              << '|' << std::setw(W_TYPE) << " Type" << "|\n";
    line();

    for (const auto& l : leases_) {
        std::cout << '|' << std::left
                  << std::setw(W_MAC)  << (' ' + l.macAddr)
                  << '|' << std::setw(W_IP)   << (' ' + l.assignedIp)
                  << '|' << std::setw(W_SRV)  << (' ' + l.serverIp)
                  << '|' << std::setw(W_LEAS)
                  << (' ' + std::to_string(l.leaseTimeSec))
                  << '|' << std::setw(W_TYPE) << (' ' + l.messageType) << "|\n";
    }
    line();
}

// ── startMonitor ─────────────────────────────────────────────────────────────
/**
 * @brief Open a raw UDP socket on port 67 and capture DHCP packets.
 *        Runs until Ctrl-C (SIGINT).
 * @param iface  Network interface name to bind to
 */
void DhcpMonitor::startMonitor(const std::string& iface) {
    signal(SIGINT, dhcpSigHandler);

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        std::cerr << "[!] Cannot create UDP socket: " << strerror(errno) << "\n"
                  << "    Run as root: sudo ./netadmin\n";
        return;
    }

    // Bind to DHCP server port
    struct sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(DHCP_SERVER_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    // Bind to specific interface
    if (!iface.empty()) {
        setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE,
                   iface.c_str(), static_cast<socklen_t>(iface.size()));
    }

    if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "[!] Bind failed: " << strerror(errno) << "\n";
        close(sock);
        return;
    }

    std::cout << "[*] DHCP monitor started on " << iface
              << " (port 67/68) — press Ctrl-C to stop\n\n";

    uint8_t buf[1500];
    struct sockaddr_in from{};
    socklen_t fromLen = sizeof(from);

    while (g_dhcpRunning) {
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&from), &fromLen);
        if (n <= 0) continue;

        DhcpLease lease;
        if (parseDhcpPacket(buf, static_cast<size_t>(n), lease)) {
            leases_.push_back(lease);
            if (lease.messageType == "OFFER") {
                ++serverOfferCount_[lease.serverIp];
                checkRogueDhcp();
            }
            std::cout << "[DHCP " << std::setw(8) << std::left
                      << lease.messageType << "] "
                      << lease.macAddr << "  "
                      << lease.assignedIp << "  via "
                      << lease.serverIp << "\n";
        }
    }
    close(sock);
    std::cout << "\n[*] Capture stopped. Summary:\n";
    printLeases();
}

} // namespace NetAdmin
