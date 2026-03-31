#pragma once
/*
 * dns_resolver.h
 * --------------
 * Declares the DnsResolver class.
 * Performs A/AAAA/MX/NS/PTR lookups and benchmarks response time.
 */

#include <string>
#include <vector>
#include <chrono>

namespace NetAdmin {

/// One DNS record returned by a lookup.
struct DnsRecord {
    std::string type;   ///< "A", "AAAA", "MX", "NS", "PTR"
    std::string value;  ///< record data
    uint32_t    ttl{0};
};

/// Full result for one domain query.
struct DnsResult {
    std::string domain;
    std::vector<DnsRecord> records;
    std::chrono::milliseconds responseTime{0};
    bool success{false};
};

class DnsResolver {
public:
    /**
     * @brief Look up all common record types for @p domain.
     * @param domain  Domain name, e.g. "example.com"
     * @return        DnsResult populated with records and timing
     */
    DnsResult resolve(const std::string& domain);

    /**
     * @brief Print the result table to stdout.
     * @param result  Output of resolve()
     */
    void printResult(const DnsResult& result) const;

private:
    /// getaddrinfo()-based A/AAAA lookup.
    std::vector<DnsRecord> lookupA(const std::string& domain) const;

    /// Raw UDP DNS query for MX/NS records.
    std::vector<DnsRecord> lookupRaw(const std::string& domain,
                                     uint16_t qtype) const;

    /// Reverse PTR lookup for an IP string.
    DnsRecord lookupPtr(const std::string& ip) const;

    /// Build a minimal DNS query packet in @p buf; returns length.
    int buildDnsQuery(const std::string& domain, uint16_t qtype,
                      uint8_t* buf, size_t bufSize) const;

    /// Parse a DNS label (handles compression pointers).
    std::string parseDnsName(const uint8_t* base, size_t totalLen,
                             size_t& offset) const;

    static constexpr const char* DNS_SERVER = "8.8.8.8";
    static constexpr int DNS_PORT           = 53;
    static constexpr int DNS_TIMEOUT_SEC    = 3;
};

} // namespace NetAdmin
