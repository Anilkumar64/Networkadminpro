/*
 * vuln_scanner.cpp
 * ----------------
 * Scans a target IP on common service ports, grabs the first 256 bytes
 * of each service banner, classifies risk level, and exports results
 * to a timestamped CSV file.
 *
 * Ports scanned: 21(FTP), 22(SSH), 23(Telnet), 25(SMTP),
 *                80(HTTP), 443(HTTPS), 3306(MySQL), 5432(PostgreSQL),
 *                8080(HTTP-Alt)
 */

#include "vuln_scanner.h"

#include <iostream>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <cstring>
#include <ctime>
#include <algorithm>

#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>

namespace NetAdmin {

// ── Port list ─────────────────────────────────────────────────────────────────
const std::vector<int> VulnScanner::SCAN_PORTS =
    {21, 22, 23, 25, 80, 443, 3306, 5432, 8080};

// ── serviceName ──────────────────────────────────────────────────────────────
/**
 * @brief Map a port number to a service name string.
 * @param port  TCP port number
 * @return      Human-readable service name
 */
std::string VulnScanner::serviceName(int port) const {
    switch (port) {
        case 21:   return "FTP";
        case 22:   return "SSH";
        case 23:   return "Telnet";
        case 25:   return "SMTP";
        case 80:   return "HTTP";
        case 443:  return "HTTPS";
        case 3306: return "MySQL";
        case 5432: return "PostgreSQL";
        case 8080: return "HTTP-Alt";
        default:   return "Unknown";
    }
}

// ── riskStr ───────────────────────────────────────────────────────────────────
/**
 * @brief Convert a RiskLevel enum to a display string.
 * @param r  Risk level enum value
 * @return   String "LOW", "MEDIUM", "HIGH", or "CRITICAL"
 */
std::string VulnScanner::riskStr(RiskLevel r) const {
    switch (r) {
        case RiskLevel::LOW:      return "LOW";
        case RiskLevel::MEDIUM:   return "MEDIUM";
        case RiskLevel::HIGH:     return "HIGH";
        case RiskLevel::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

// ── classifyRisk ─────────────────────────────────────────────────────────────
/**
 * @brief Determine the risk level for an open port based on port number
 *        and banner content.
 * @param port    Open TCP port
 * @param banner  Banner string grabbed from the service
 * @return        RiskLevel enum value
 */
RiskLevel VulnScanner::classifyRisk(int port, const std::string& banner) const {
    // Critical: plaintext protocols that expose credentials
    if (port == 23) return RiskLevel::CRITICAL; // Telnet — plaintext
    if (port == 21) return RiskLevel::HIGH;      // FTP  — plaintext auth

    // High: database ports exposed externally
    if (port == 3306 || port == 5432) return RiskLevel::HIGH;

    // High: SMTP on a non-mail server banner
    if (port == 25) return RiskLevel::MEDIUM;

    // HTTP without encryption
    if (port == 80) {
        // If banner hints at admin panel
        std::string lower = banner;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
        if (lower.find("admin") != std::string::npos ||
            lower.find("phpmyadmin") != std::string::npos)
            return RiskLevel::HIGH;
        return RiskLevel::MEDIUM;
    }

    // HTTPS and SSH are generally low risk
    if (port == 443) return RiskLevel::LOW;
    if (port == 22)  return RiskLevel::LOW;

    return RiskLevel::LOW;
}

// ── grabBanner ────────────────────────────────────────────────────────────────
/**
 * @brief Connect to ip:port and receive up to BANNER_SIZE bytes.
 *        For HTTP, sends a minimal GET request first to trigger a response.
 * @param ip    Target IP string
 * @param port  TCP port
 * @return      Banner string (may be empty if service sends nothing)
 */
std::string VulnScanner::grabBanner(const std::string& ip, int port) const {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return "";

    // Set connect + receive timeout
    struct timeval tv { 1, 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    // Non-blocking connect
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
    struct timeval tv2 { 1, 0 };

    if (select(sock + 1, nullptr, &fdset, nullptr, &tv2) != 1) {
        close(sock); return "";
    }
    int err = 0; socklen_t len = sizeof(err);
    getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len);
    if (err != 0) { close(sock); return ""; }

    // Restore blocking for recv
    fcntl(sock, F_SETFL, flags);

    // HTTP: send a request to get a real response
    if (port == 80 || port == 8080) {
        std::string req = "GET / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n";
        send(sock, req.c_str(), req.size(), 0);
    }

    char buf[BANNER_SIZE + 1];
    memset(buf, 0, sizeof(buf));
    ssize_t n = recv(sock, buf, BANNER_SIZE, 0);
    close(sock);

    if (n <= 0) return "";

    // Strip non-printable characters except newline/tab
    std::string banner;
    banner.reserve(n);
    for (ssize_t i = 0; i < n; ++i) {
        unsigned char c = static_cast<unsigned char>(buf[i]);
        if (c == '\n' || c == '\r') { banner += ' '; continue; }
        if (c >= 32 && c < 127) banner += static_cast<char>(c);
    }
    // Trim to first 80 chars for display
    if (banner.size() > 80) banner = banner.substr(0, 77) + "...";
    return banner;
}

// ── scan ─────────────────────────────────────────────────────────────────────
/**
 * @brief Probe all SCAN_PORTS on @p target; grab banners and classify risk.
 * @param target  Target IPv4 address string
 * @return        Vector of VulnEntry for every probed port
 */
std::vector<VulnEntry> VulnScanner::scan(const std::string& target) {
    std::vector<VulnEntry> entries;
    std::cout << "[*] Scanning " << target << " on "
              << SCAN_PORTS.size() << " ports...\n\n";

    for (int port : SCAN_PORTS) {
        VulnEntry e;
        e.port    = port;
        e.service = serviceName(port);

        // Quick connect test
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        int fl = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, fl | O_NONBLOCK);

        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, target.c_str(), &addr.sin_addr);

        connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));

        fd_set fdset; FD_ZERO(&fdset); FD_SET(sock, &fdset);
        struct timeval tv { 0, CONNECT_TIMEOUT_MS * 1000 };

        if (select(sock + 1, nullptr, &fdset, nullptr, &tv) == 1) {
            int err = 0; socklen_t elen = sizeof(err);
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &elen);
            e.open = (err == 0);
        }
        close(sock);

        if (e.open) {
            std::cout << "  [OPEN] " << std::setw(6) << port
                      << "/" << std::left << std::setw(12) << e.service
                      << " — grabbing banner...\n";
            e.banner = grabBanner(target, port);
            e.risk   = classifyRisk(port, e.banner);
        } else {
            e.risk = RiskLevel::LOW;
        }
        entries.push_back(e);
    }
    return entries;
}

// ── printReport ──────────────────────────────────────────────────────────────
/**
 * @brief Print the vulnerability report as an ASCII table.
 * @param entries  Output of scan()
 */
void VulnScanner::printReport(const std::vector<VulnEntry>& entries) const {
    const int W_PORT = 7;
    const int W_SVC  = 14;
    const int W_RISK = 10;
    const int W_BNRN = 60;

    auto line = [&]() {
        std::cout << '+' << std::string(W_PORT, '-')
                  << '+' << std::string(W_SVC,  '-')
                  << '+' << std::string(W_RISK, '-')
                  << '+' << std::string(W_BNRN, '-') << "+\n";
    };

    std::cout << "\n=== Vulnerability Scan Report ===\n";
    line();
    std::cout << '|' << std::left
              << std::setw(W_PORT) << " Port"
              << '|' << std::setw(W_SVC)  << " Service"
              << '|' << std::setw(W_RISK) << " Risk"
              << '|' << std::setw(W_BNRN) << " Banner" << "|\n";
    line();

    int openCount = 0;
    for (const auto& e : entries) {
        if (!e.open) continue;
        ++openCount;

        // Colour-code risk: CRITICAL/HIGH in bold
        std::string rStr = riskStr(e.risk);
        if (e.risk == RiskLevel::CRITICAL || e.risk == RiskLevel::HIGH)
            rStr = "[!]" + rStr;

        std::cout << '|' << std::left
                  << std::setw(W_PORT) << (' ' + std::to_string(e.port))
                  << '|' << std::setw(W_SVC)  << (' ' + e.service)
                  << '|' << std::setw(W_RISK) << (' ' + rStr)
                  << '|' << std::setw(W_BNRN)
                  << (' ' + (e.banner.empty() ? "(no banner)" : e.banner))
                  << "|\n";
    }
    line();
    std::cout << "[+] " << openCount << " open port(s) found.\n";
}

// ── exportCsv ────────────────────────────────────────────────────────────────
/**
 * @brief Export scan results to a CSV file named scan_report_YYYYMMDD.csv.
 * @param entries  Output of scan()
 */
void VulnScanner::exportCsv(const std::vector<VulnEntry>& entries) const {
    time_t now = time(nullptr);
    struct tm* t = localtime(&now);
    char dateBuf[16];
    strftime(dateBuf, sizeof(dateBuf), "%Y%m%d", t);

    std::string filename = "scan_report_" + std::string(dateBuf) + ".csv";
    std::ofstream f(filename);
    if (!f.is_open()) {
        std::cerr << "[!] Cannot write CSV to " << filename << "\n";
        return;
    }

    f << "Port,Service,Open,RiskLevel,Banner\n";
    for (const auto& e : entries) {
        // Escape any commas inside banner
        std::string banner = e.banner;
        if (banner.find(',') != std::string::npos)
            banner = '"' + banner + '"';

        f << e.port << ','
          << e.service << ','
          << (e.open ? "true" : "false") << ','
          << riskStr(e.risk) << ','
          << banner << '\n';
    }
    std::cout << "[+] CSV report saved to: " << filename << "\n";
}

} // namespace NetAdmin
