/*
 * report_generator.cpp
 * --------------------
 * Compiles all scan results collected during the current session
 * into a single plain-text report file and a companion CSV.
 * The report filename includes a full timestamp for uniqueness.
 */

#include "report_generator.h"

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <unistd.h>
#include <climits>

namespace NetAdmin {

// ── timestamp ────────────────────────────────────────────────────────────────
/**
 * @brief Return the current date-time as "YYYYMMDD_HHMMSS".
 * @return  Formatted timestamp string
 */
std::string ReportGenerator::timestamp() const {
    time_t now = time(nullptr);
    struct tm* t = localtime(&now);
    char buf[20];
    strftime(buf, sizeof(buf), "%Y%m%d_%H%M%S", t);
    return buf;
}

// ── buildReportText ───────────────────────────────────────────────────────────
/**
 * @brief Assemble the full plain-text report as a std::string.
 * @param data  Aggregated session data from all modules
 * @return      Multi-line report string
 */
std::string ReportGenerator::buildReportText(const SessionData& data) const {
    std::ostringstream oss;

    // ── Header ────────────────────────────────────────────────────────────────
    char hostname[HOST_NAME_MAX + 1] = "(unknown)";
    gethostname(hostname, sizeof(hostname));

    time_t now = time(nullptr);
    std::string timeStr = ctime(&now);
    if (!timeStr.empty() && timeStr.back() == '\n') timeStr.pop_back();

    oss << "========================================================\n"
        << "   NetAdmin Pro — Session Report\n"
        << "========================================================\n"
        << "Generated : " << timeStr << "\n"
        << "Host      : " << hostname << "\n"
        << "========================================================\n\n";

    // ── Network Scan results ──────────────────────────────────────────────────
    if (!data.scanResults.empty()) {
        oss << "---[ Network Scanner ]---\n";
        oss << std::left
            << std::setw(18) << "IP Address"
            << std::setw(30) << "Hostname"
            << "Open Ports\n"
            << std::string(70, '-') << "\n";

        int alive = 0;
        for (const auto& r : data.scanResults) {
            if (!r.isAlive) continue;
            ++alive;
            std::string ports;
            for (size_t i = 0; i < r.openPorts.size(); ++i) {
                if (i) ports += ',';
                ports += std::to_string(r.openPorts[i]);
            }
            oss << std::setw(18) << r.ip
                << std::setw(30) << (r.hostname.empty() ? "-" : r.hostname)
                << (ports.empty() ? "none" : ports) << "\n";
        }
        oss << "Summary: " << alive << " host(s) alive out of "
            << data.scanResults.size() << " scanned.\n\n";
    }

    // ── Vulnerability Scan results ────────────────────────────────────────────
    if (!data.vulnEntries.empty()) {
        oss << "---[ Vulnerability Scanner ]---\n";
        oss << std::left
            << std::setw(7)  << "Port"
            << std::setw(14) << "Service"
            << std::setw(10) << "Risk"
            << "Banner\n"
            << std::string(80, '-') << "\n";

        int openCount = 0;
        for (const auto& e : data.vulnEntries) {
            if (!e.open) continue;
            ++openCount;
            std::string risk;
            switch (e.risk) {
                case RiskLevel::LOW:      risk = "LOW";      break;
                case RiskLevel::MEDIUM:   risk = "MEDIUM";   break;
                case RiskLevel::HIGH:     risk = "HIGH";     break;
                case RiskLevel::CRITICAL: risk = "CRITICAL"; break;
            }
            oss << std::setw(7)  << e.port
                << std::setw(14) << e.service
                << std::setw(10) << risk
                << (e.banner.empty() ? "(no banner)" : e.banner) << "\n";
        }
        oss << "Summary: " << openCount << " open port(s).\n\n";
    }

    // ── DNS results ───────────────────────────────────────────────────────────
    if (!data.dnsResults.empty()) {
        oss << "---[ DNS Resolver ]---\n";
        for (const auto& d : data.dnsResults) {
            oss << "Domain: " << d.domain
                << "  (query time: " << d.responseTime.count() << " ms)\n";
            for (const auto& r : d.records) {
                oss << "  " << std::setw(6) << r.type
                    << "  " << r.value << "\n";
            }
            oss << "\n";
        }
    }

    // ── VPN status results ────────────────────────────────────────────────────
    if (!data.vpnStatuses.empty()) {
        oss << "---[ VPN Checker ]---\n";
        for (const auto& v : data.vpnStatuses) {
            oss << "Endpoint       : " << v.endpointIp << ":" << v.endpointPort << "\n"
                << "TCP Reachable  : " << (v.tcpReachable    ? "YES" : "NO")  << "\n"
                << "Tunnel (tun/tap): " << (v.tunInterfaceUp ? "YES" : "NO")  << "\n"
                << "Latency        : " << v.latency.count() << " ms\n"
                << "DNS Leak       : " << (v.dnsLeakDetected ? "YES" : "NO")  << "\n\n";
        }
    }

    // ── Bandwidth summary ─────────────────────────────────────────────────────
    if (!data.bandwidthSummary.empty()) {
        oss << "---[ Bandwidth Monitor ]---\n"
            << data.bandwidthSummary << "\n\n";
    }

    // ── SNMP summary ──────────────────────────────────────────────────────────
    if (!data.snmpSummary.empty()) {
        oss << "---[ SNMP Poller ]---\n"
            << data.snmpSummary << "\n\n";
    }

    oss << "========================================================\n"
        << "   End of Report\n"
        << "========================================================\n";

    return oss.str();
}

// ── appendVulnCsv ─────────────────────────────────────────────────────────────
/**
 * @brief Write a CSV summary of vulnerability entries alongside the report.
 * @param basePath  Path of the main .txt report (CSV gets same name, .csv ext)
 * @param entries   Vulnerability scan entries
 */
void ReportGenerator::appendVulnCsv(const std::string& basePath,
                                     const std::vector<VulnEntry>& entries) const {
    // Replace .txt extension with .csv
    std::string csvPath = basePath;
    size_t dot = csvPath.rfind('.');
    if (dot != std::string::npos) csvPath = csvPath.substr(0, dot);
    csvPath += "_vulns.csv";

    std::ofstream f(csvPath);
    if (!f.is_open()) return;

    f << "Port,Service,Open,Risk,Banner\n";
    for (const auto& e : entries) {
        std::string risk;
        switch (e.risk) {
            case RiskLevel::LOW:      risk = "LOW";      break;
            case RiskLevel::MEDIUM:   risk = "MEDIUM";   break;
            case RiskLevel::HIGH:     risk = "HIGH";     break;
            case RiskLevel::CRITICAL: risk = "CRITICAL"; break;
        }
        std::string banner = e.banner;
        if (banner.find(',') != std::string::npos)
            banner = '"' + banner + '"';

        f << e.port << ',' << e.service << ','
          << (e.open ? "true" : "false") << ','
          << risk << ',' << banner << '\n';
    }
    std::cout << "[+] Vuln CSV saved to: " << csvPath << "\n";
}

// ── generate ─────────────────────────────────────────────────────────────────
/**
 * @brief Build and write the full session report to disk.
 * @param data  All module results collected in the session
 * @return      File path of the written report
 */
std::string ReportGenerator::generate(const SessionData& data) const {
    std::string fname = "netadmin_report_" + timestamp() + ".txt";

    std::string content = buildReportText(data);

    std::ofstream f(fname);
    if (!f.is_open()) {
        std::cerr << "[!] Cannot write report to " << fname << "\n";
        return "";
    }
    f << content;
    f.close();

    std::cout << "[+] Report saved to: " << fname << "\n";

    // Also write CSV for vuln data if present
    if (!data.vulnEntries.empty()) {
        appendVulnCsv(fname, data.vulnEntries);
    }

    return fname;
}

// ── printSummary ─────────────────────────────────────────────────────────────
/**
 * @brief Print a brief summary of the saved report to stdout.
 * @param filePath  Path returned by generate()
 */
void ReportGenerator::printSummary(const std::string& filePath) const {
    if (filePath.empty()) {
        std::cout << "[!] No report was generated.\n";
        return;
    }
    std::cout << "\n=== Report Summary ===\n"
              << "File    : " << filePath << "\n";

    // Count lines as a proxy for report size
    std::ifstream f(filePath);
    int lines = 0;
    std::string line;
    while (std::getline(f, line)) ++lines;
    std::cout << "Lines   : " << lines << "\n"
              << "Open the file with: cat " << filePath << "\n";
}

} // namespace NetAdmin
