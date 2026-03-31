/*
 * network_scanner.cpp
 * -------------------
 * Implementation of NetworkScanner.
 * Uses raw ICMP sockets for ping sweeps and TCP connect() for port probing.
 * Scanning is parallelised across THREAD_COUNT worker threads.
 *
 * Requires root privileges (raw socket creation).
 */

#include "network_scanner.h"

#include <iostream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <algorithm>
#include <thread>
#include <mutex>

#include <cstring>
#include <cerrno>
#include <cmath>

#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>

namespace NetAdmin {

// ── Default port list ────────────────────────────────────────────────────────
const std::vector<int> NetworkScanner::DEFAULT_PORTS = {22, 80, 443, 3389, 8080};

// ── ICMP checksum ─────────────────────────────────────────────────────────────
/**
 * @brief Compute the Internet checksum over @p len bytes starting at @p buf.
 * @param buf  Byte buffer
 * @param len  Number of bytes
 * @return     16-bit one's-complement checksum
 */
static uint16_t icmpChecksum(const void* buf, size_t len) {
    uint32_t sum = 0;
    const uint16_t* p = reinterpret_cast<const uint16_t*>(buf);
    while (len > 1) { sum += *p++; len -= 2; }
    if (len == 1) sum += *reinterpret_cast<const uint8_t*>(p);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

// ── parseRange ────────────────────────────────────────────────────────────────
/**
 * @brief Parse "192.168.1.1-254" into individual IP strings.
 *        Supports "A.B.C.X-Y" notation only.
 * @param range  IP range, e.g. "192.168.1.1-254"
 * @return       Vector of IP strings
 */
std::vector<std::string> NetworkScanner::parseRange(const std::string& range) {
    std::vector<std::string> ips;
    auto dashPos = range.rfind('-');
    if (dashPos == std::string::npos) {
        // Single IP
        ips.push_back(range);
        return ips;
    }

    std::string prefix = range.substr(0, range.rfind('.') + 1); // "192.168.1."
    std::string startStr = range.substr(range.rfind('.') + 1, dashPos - range.rfind('.') - 1);
    std::string endStr   = range.substr(dashPos + 1);

    int startOctet = std::stoi(startStr);
    int endOctet   = std::stoi(endStr);

    for (int i = startOctet; i <= endOctet; ++i) {
        ips.push_back(prefix + std::to_string(i));
    }
    return ips;
}

// ── pingHost ─────────────────────────────────────────────────────────────────
/**
 * @brief Send one ICMP echo request; return true if a reply arrives.
 * @param ip  Target IPv4 string
 * @return    true if host responded within DEFAULT_TIMEOUT_MS
 */
bool NetworkScanner::pingHost(const std::string& ip) const {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) {
        if (errno == EPERM) {
            std::cerr << "[!] Raw socket permission denied. "
                         "Run as root: sudo ./netadmin\n";
        }
        return false;
    }

    // Set receive timeout
    struct timeval tv;
    tv.tv_sec  = 0;
    tv.tv_usec = DEFAULT_TIMEOUT_MS * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    // Build ICMP echo request
    struct icmphdr icmpHdr{};
    icmpHdr.type             = ICMP_ECHO;
    icmpHdr.code             = 0;
    icmpHdr.un.echo.id       = static_cast<uint16_t>(getpid() & 0xFFFF);
    icmpHdr.un.echo.sequence = 1;
    icmpHdr.checksum         = icmpChecksum(&icmpHdr, sizeof(icmpHdr));

    struct sockaddr_in dest{};
    dest.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &dest.sin_addr);

    sendto(sock, &icmpHdr, sizeof(icmpHdr), 0,
           reinterpret_cast<sockaddr*>(&dest), sizeof(dest));

    // Wait for reply
    uint8_t recvBuf[1024];
    struct sockaddr_in from{};
    socklen_t fromLen = sizeof(from);
    ssize_t n = recvfrom(sock, recvBuf, sizeof(recvBuf), 0,
                         reinterpret_cast<sockaddr*>(&from), &fromLen);
    close(sock);
    return n > 0;
}

// ── probePort ────────────────────────────────────────────────────────────────
/**
 * @brief Attempt a non-blocking TCP connect to ip:port.
 * @param ip    Target IP string
 * @param port  TCP port number
 * @return      true if connection succeeds within DEFAULT_TIMEOUT_MS
 */
bool NetworkScanner::probePort(const std::string& ip, int port) const {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    // Non-blocking mode
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

    connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));

    fd_set fdset;
    FD_ZERO(&fdset);
    FD_SET(sock, &fdset);

    struct timeval tv;
    tv.tv_sec  = 0;
    tv.tv_usec = DEFAULT_TIMEOUT_MS * 1000;

    bool open = false;
    if (select(sock + 1, nullptr, &fdset, nullptr, &tv) == 1) {
        int err = 0;
        socklen_t len = sizeof(err);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len);
        open = (err == 0);
    }
    close(sock);
    return open;
}

// ── resolveHostname ───────────────────────────────────────────────────────────
/**
 * @brief Perform a reverse DNS lookup.
 * @param ip  IPv4 string
 * @return    Hostname string, or empty if unresolvable
 */
std::string NetworkScanner::resolveHostname(const std::string& ip) const {
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);

    char host[NI_MAXHOST];
    if (getnameinfo(reinterpret_cast<sockaddr*>(&sa), sizeof(sa),
                    host, NI_MAXHOST, nullptr, 0, NI_NAMEREQD) == 0) {
        return host;
    }
    return "";
}

// ── scanWorker ────────────────────────────────────────────────────────────────
/**
 * @brief Thread worker: scans a subset of IPs [startIdx, endIdx).
 * @param ips       Full IP list
 * @param ports     Ports to probe
 * @param results   Shared result vector (protected by internal mutex)
 * @param startIdx  Start index (inclusive)
 * @param endIdx    End index (exclusive)
 */
void NetworkScanner::scanWorker(const std::vector<std::string>& ips,
                                const std::vector<int>& ports,
                                std::vector<ScanResult>& results,
                                int startIdx, int endIdx) const {
    static std::mutex mu;
    for (int i = startIdx; i < endIdx; ++i) {
        const std::string& ip = ips[i];
        ScanResult res;
        res.ip       = ip;
        res.isAlive  = pingHost(ip);

        if (res.isAlive) {
            res.hostname = resolveHostname(ip);
            for (int p : ports) {
                if (probePort(ip, p)) res.openPorts.push_back(p);
            }
        }
        std::lock_guard<std::mutex> lock(mu);
        results[i] = std::move(res);
    }
}

// ── scan ─────────────────────────────────────────────────────────────────────
/**
 * @brief Orchestrate a full multi-threaded scan.
 * @param range  IP range string
 * @param ports  TCP ports to probe (uses DEFAULT_PORTS if empty)
 * @return       Vector of ScanResult, one per host
 */
std::vector<ScanResult> NetworkScanner::scan(const std::string& range,
                                              const std::vector<int>& ports) {
    const std::vector<int>& p = ports.empty() ? DEFAULT_PORTS : ports;
    std::vector<std::string> ips = parseRange(range);
    std::vector<ScanResult>  results(ips.size());

    int total   = static_cast<int>(ips.size());
    int perThread = std::max(1, total / THREAD_COUNT);

    std::vector<std::thread> threads;
    threads.reserve(THREAD_COUNT);

    std::cout << "[*] Scanning " << total << " hosts across "
              << THREAD_COUNT << " threads...\n";

    for (int t = 0; t < THREAD_COUNT; ++t) {
        int start = t * perThread;
        int end   = (t == THREAD_COUNT - 1) ? total : start + perThread;
        if (start >= total) break;
        threads.emplace_back(&NetworkScanner::scanWorker, this,
                             std::cref(ips), std::cref(p),
                             std::ref(results), start, end);
    }
    for (auto& th : threads) th.join();

    return results;
}

// ── printResults ─────────────────────────────────────────────────────────────
/**
 * @brief Print an ASCII table of scan results.
 * @param results  Output of scan()
 */
void NetworkScanner::printResults(const std::vector<ScanResult>& results) const {
    const int W_IP   = 16;
    const int W_HOST = 30;
    const int W_PORT = 30;
    const int W_STAT =  8;

    auto line = [&]() {
        std::cout << '+' << std::string(W_IP,   '-')
                  << '+' << std::string(W_HOST, '-')
                  << '+' << std::string(W_PORT, '-')
                  << '+' << std::string(W_STAT, '-') << "+\n";
    };

    line();
    std::cout << '|' << std::left
              << std::setw(W_IP)   << " IP Address"
              << '|' << std::setw(W_HOST) << " Hostname"
              << '|' << std::setw(W_PORT) << " Open Ports"
              << '|' << std::setw(W_STAT) << " Status" << "|\n";
    line();

    int alive = 0;
    for (const auto& r : results) {
        if (!r.isAlive) continue;
        ++alive;
        std::string portStr;
        for (size_t i = 0; i < r.openPorts.size(); ++i) {
            if (i) portStr += ',';
            portStr += std::to_string(r.openPorts[i]);
        }
        std::cout << '|' << std::left
                  << std::setw(W_IP)   << (' ' + r.ip)
                  << '|' << std::setw(W_HOST)
                  << (' ' + (r.hostname.empty() ? "-" : r.hostname))
                  << '|' << std::setw(W_PORT)
                  << (' ' + (portStr.empty() ? "none" : portStr))
                  << '|' << std::setw(W_STAT) << " UP" << "|\n";
    }
    line();
    std::cout << "[+] " << alive << " host(s) alive out of "
              << results.size() << " scanned.\n";
}

} // namespace NetAdmin
