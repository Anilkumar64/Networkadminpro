#pragma once
/*
 * report_generator.h
 * ------------------
 * Declares the ReportGenerator class.
 * Aggregates results from all modules run in the current session
 * and writes a plain-text + CSV report to disk.
 */

#include <string>
#include <vector>
#include "network_scanner.h"
#include "vuln_scanner.h"
#include "dns_resolver.h"
#include "vpn_checker.h"

namespace NetAdmin {

/// Container for all session data passed to the report generator.
struct SessionData {
    std::vector<ScanResult>  scanResults;
    std::vector<VulnEntry>   vulnEntries;
    std::vector<DnsResult>   dnsResults;
    std::vector<VpnStatus>   vpnStatuses;
    std::string              bandwidthSummary;
    std::string              snmpSummary;
};

class ReportGenerator {
public:
    /**
     * @brief Compile all session data and write a report file.
     * @param data      Aggregated session data from all modules
     * @return          Path of the report file written
     */
    std::string generate(const SessionData& data) const;

    /**
     * @brief Print a summary of the report to stdout.
     * @param filePath  Path returned by generate()
     */
    void printSummary(const std::string& filePath) const;

private:
    /// Build the text content of the report as a string.
    std::string buildReportText(const SessionData& data) const;

    /// Append a CSV summary of VulnEntry results.
    void appendVulnCsv(const std::string& basePath,
                       const std::vector<VulnEntry>& entries) const;

    /// Return a formatted timestamp string "YYYYMMDD_HHMMSS".
    std::string timestamp() const;
};

} // namespace NetAdmin
