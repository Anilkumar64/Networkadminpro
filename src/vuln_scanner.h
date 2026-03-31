#pragma once
/*
 * vuln_scanner.h
 * --------------
 * Declares the VulnScanner class.
 * Port-scans common services, grabs banners, flags risky services,
 * and exports results to a CSV file.
 */

#include <string>
#include <vector>

namespace NetAdmin {

/// Risk classification for an open port/service.
enum class RiskLevel { LOW, MEDIUM, HIGH, CRITICAL };

/// One entry in the vulnerability scan report.
struct VulnEntry {
    int         port{0};
    std::string service;    ///< e.g. "SSH", "Telnet", "HTTP"
    RiskLevel   risk{RiskLevel::LOW};
    std::string banner;     ///< first 256 bytes received
    bool        open{false};
};

class VulnScanner {
public:
    /**
     * @brief Scan @p target and return all findings.
     * @param target  Target IP address
     * @return        Vector of VulnEntry for every probed port
     */
    std::vector<VulnEntry> scan(const std::string& target);

    /**
     * @brief Pretty-print the report table to stdout.
     * @param entries  Output of scan()
     */
    void printReport(const std::vector<VulnEntry>& entries) const;

    /**
     * @brief Export entries to a CSV file named scan_report_YYYYMMDD.csv.
     * @param entries  Output of scan()
     */
    void exportCsv(const std::vector<VulnEntry>& entries) const;

private:
    /// Connect to a port, grab up to 256 bytes of banner.
    std::string grabBanner(const std::string& ip, int port) const;

    /// Classify a port+banner pair into a risk level.
    RiskLevel classifyRisk(int port, const std::string& banner) const;

    /// Map port number to service name string.
    std::string serviceName(int port) const;

    /// Convert RiskLevel enum to display string.
    std::string riskStr(RiskLevel r) const;

    static const std::vector<int> SCAN_PORTS;
    static constexpr int CONNECT_TIMEOUT_MS = 1000;
    static constexpr int BANNER_SIZE        = 256;
};

} // namespace NetAdmin
