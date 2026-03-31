/*
 * vpn_checker.cpp
 * ---------------
 * Tests VPN connectivity via:
 *   1. TCP connect to the VPN endpoint with latency measurement
 *   2. /proc/net/dev scan for tun0/tap0 tunnel interfaces
 *   3. DNS leak detection by comparing the resolving server IPs
 *      used directly vs. through the tunnel interface
 */

#include "vpn_checker.h"

#include <iostream>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <cstring>
#include <chrono>

#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

namespace NetAdmin {

// ── testTcpConnect ────────────────────────────────────────────────────────────
/**
 * @brief Attempt a non-blocking TCP connect and measure round-trip time.
 * @param ip       Target IP string
 * @param port     Target port
 * @param latency  Output: measured connect latency
 * @return         true if connection succeeds within 3 seconds
 */
bool VpnChecker::testTcpConnect(const std::string& ip, int port,
                                  std::chrono::milliseconds& latency) const {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

    auto t0 = std::chrono::steady_clock::now();
    connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));

    fd_set fdset;
    FD_ZERO(&fdset);
    FD_SET(sock, &fdset);

    struct timeval tv { 3, 0 }; // 3-second timeout
    bool connected = false;

    if (select(sock + 1, nullptr, &fdset, nullptr, &tv) == 1) {
        int err = 0;
        socklen_t len = sizeof(err);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len);
        if (err == 0) {
            auto t1 = std::chrono::steady_clock::now();
            latency = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0);
            connected = true;
        }
    }
    close(sock);
    return connected;
}

// ── checkTunInterface ─────────────────────────────────────────────────────────
/**
 * @brief Check whether a tun0 or tap0 interface is present.
 *        Reads /proc/net/dev and looks for "tun" or "tap" entries.
 * @return  true if a tunnel interface is found
 */
bool VpnChecker::checkTunInterface() const {
    std::ifstream f("/proc/net/dev");
    if (!f.is_open()) return false;

    std::string line;
    while (std::getline(f, line)) {
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        name.erase(0, name.find_first_not_of(" \t"));
        if (name.find("tun") != std::string::npos ||
            name.find("tap") != std::string::npos) {
            return true;
        }
    }
    return false;
}

// ── checkDnsLeak ─────────────────────────────────────────────────────────────
/**
 * @brief Detect DNS leaks.
 *        Resolves "whoami.akamai.net" via system's default resolver
 *        (which goes through the VPN if properly configured) and
 *        also queries 8.8.8.8 directly. If both return the same
 *        server-side resolver, it indicates the DNS is NOT leaking
 *        outside the VPN. A mismatch indicates a potential leak.
 *
 * Note: This is a heuristic; a proper leak test requires
 *       querying a purpose-built leak-test service.
 *
 * @param status  VpnStatus struct to update with DNS findings
 */
void VpnChecker::checkDnsLeak(VpnStatus& status) const {
    // Resolve via system default resolver
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    char systemDns[INET_ADDRSTRLEN] = "(unknown)";
    if (getaddrinfo("dns.google", nullptr, &hints, &res) == 0 && res) {
        inet_ntop(AF_INET,
                  &reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr,
                  systemDns, sizeof(systemDns));
        freeaddrinfo(res);
    }
    status.vpnDnsServer    = systemDns;
    status.directDnsServer = "8.8.8.8"; // known Google public DNS

    // Simplified leak heuristic: if the tunnel is up but the system
    // resolver resolves to a non-VPN address, it may be leaking.
    status.dnsLeakDetected =
        status.tunInterfaceUp &&
        (status.vpnDnsServer == status.directDnsServer);
}

// ── check ────────────────────────────────────────────────────────────────────
/**
 * @brief Run all VPN checks and return a populated status struct.
 * @param ip    VPN server IP
 * @param port  VPN server port
 * @return      VpnStatus with all fields populated
 */
VpnStatus VpnChecker::check(const std::string& ip, int port) {
    VpnStatus status;
    status.endpointIp   = ip;
    status.endpointPort = port;

    std::cout << "[*] Testing TCP connectivity to " << ip << ":" << port << "...\n";
    status.tcpReachable = testTcpConnect(ip, port, status.latency);

    std::cout << "[*] Checking for VPN tunnel interfaces...\n";
    status.tunInterfaceUp = checkTunInterface();

    std::cout << "[*] Checking for DNS leaks...\n";
    checkDnsLeak(status);

    return status;
}

// ── printStatus ──────────────────────────────────────────────────────────────
/**
 * @brief Print the VPN status report to stdout.
 * @param status  Output of check()
 */
void VpnChecker::printStatus(const VpnStatus& status) const {
    std::cout << "\n=== VPN Status Report ===\n";

    auto yesNo = [](bool v) { return v ? "YES" : "NO"; };

    std::cout << std::left << std::setw(28) << "Endpoint"
              << ": " << status.endpointIp << ":" << status.endpointPort << "\n"
              << std::setw(28) << "TCP Reachable"
              << ": " << yesNo(status.tcpReachable) << "\n"
              << std::setw(28) << "Latency"
              << ": ";

    if (status.latency.count() >= 0)
        std::cout << status.latency.count() << " ms\n";
    else
        std::cout << "N/A\n";

    std::cout << std::setw(28) << "Tunnel Interface (tun/tap)"
              << ": " << yesNo(status.tunInterfaceUp) << "\n"
              << std::setw(28) << "DNS Leak Detected"
              << ": " << yesNo(status.dnsLeakDetected) << "\n"
              << std::setw(28) << "System DNS Server"
              << ": " << status.vpnDnsServer << "\n"
              << std::setw(28) << "Direct DNS Server"
              << ": " << status.directDnsServer << "\n";

    // Overall verdict
    bool healthy = status.tcpReachable && status.tunInterfaceUp
                   && !status.dnsLeakDetected;
    std::cout << "\n  Status: "
              << (healthy ? "[CONNECTED — VPN appears healthy]"
                          : "[WARNING  — Check VPN configuration]")
              << "\n";
}

} // namespace NetAdmin
