/*
 * dns_resolver.cpp
 * ----------------
 * DNS resolver supporting A, AAAA, MX, NS, and PTR record lookups.
 * A/AAAA queries use getaddrinfo(); MX/NS use a hand-crafted UDP
 * DNS query sent directly to 8.8.8.8:53. Response time is measured
 * with std::chrono for each query type.
 */

#include "dns_resolver.h"

#include <iostream>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <stdexcept>

#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/time.h>

namespace NetAdmin {

// ── DNS query type constants ──────────────────────────────────────────────────
static constexpr uint16_t QTYPE_A    =  1;
static constexpr uint16_t QTYPE_NS   =  2;
static constexpr uint16_t QTYPE_MX   = 15;
static constexpr uint16_t QTYPE_AAAA = 28;
static constexpr uint16_t QCLASS_IN  =  1;

// ── buildDnsQuery ─────────────────────────────────────────────────────────────
/**
 * @brief Encode a DNS question into a raw query packet.
 * @param domain   Domain name, e.g. "example.com"
 * @param qtype    DNS query type (QTYPE_A, QTYPE_MX, etc.)
 * @param buf      Output buffer
 * @param bufSize  Size of output buffer
 * @return         Number of bytes written to buf, or -1 on error
 */
int DnsResolver::buildDnsQuery(const std::string& domain, uint16_t qtype,
                                uint8_t* buf, size_t bufSize) const {
    if (bufSize < 512) return -1;

    memset(buf, 0, bufSize);
    size_t pos = 0;

    // Transaction ID
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    // Flags: standard query, recursion desired
    buf[pos++] = 0x01; buf[pos++] = 0x00;
    // QDCOUNT = 1
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    // ANCOUNT, NSCOUNT, ARCOUNT = 0
    for (int i = 0; i < 6; ++i) buf[pos++] = 0x00;

    // Encode domain name: split on '.' and write length-prefixed labels
    std::istringstream ss(domain);
    std::string label;
    while (std::getline(ss, label, '.')) {
        buf[pos++] = static_cast<uint8_t>(label.size());
        for (char c : label) buf[pos++] = static_cast<uint8_t>(c);
    }
    buf[pos++] = 0x00; // root label

    // QTYPE
    buf[pos++] = static_cast<uint8_t>(qtype >> 8);
    buf[pos++] = static_cast<uint8_t>(qtype & 0xFF);
    // QCLASS = IN
    buf[pos++] = 0x00; buf[pos++] = 0x01;

    return static_cast<int>(pos);
}

// ── parseDnsName ─────────────────────────────────────────────────────────────
/**
 * @brief Parse a DNS name from a response buffer, handling compression.
 * @param base      Pointer to start of DNS message
 * @param totalLen  Total length of the message buffer
 * @param offset    On input: position of name; on output: position after name
 * @return          Decoded domain name string
 */
std::string DnsResolver::parseDnsName(const uint8_t* base, size_t totalLen,
                                       size_t& offset) const {
    std::string name;
    int jumps = 0;
    size_t pos = offset;

    while (pos < totalLen) {
        uint8_t len = base[pos];
        if (len == 0) { ++pos; break; }

        if ((len & 0xC0) == 0xC0) { // compression pointer
            if (pos + 1 >= totalLen) break;
            size_t ptr = ((len & 0x3F) << 8) | base[pos + 1];
            if (jumps == 0) offset = pos + 2;
            pos = ptr;
            ++jumps;
            if (jumps > 10) break;
            continue;
        }

        ++pos;
        if (!name.empty()) name += '.';
        for (uint8_t i = 0; i < len && pos < totalLen; ++i)
            name += static_cast<char>(base[pos++]);
    }

    if (jumps == 0) offset = pos;
    return name;
}

// ── lookupA ──────────────────────────────────────────────────────────────────
/**
 * @brief Perform A and AAAA lookups using getaddrinfo().
 * @param domain  Domain name to resolve
 * @return        Vector of DnsRecord with type "A" or "AAAA"
 */
std::vector<DnsRecord> DnsResolver::lookupA(const std::string& domain) const {
    std::vector<DnsRecord> records;
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(domain.c_str(), nullptr, &hints, &res) != 0 || !res)
        return records;

    for (struct addrinfo* p = res; p; p = p->ai_next) {
        DnsRecord r;
        char buf[INET6_ADDRSTRLEN];
        if (p->ai_family == AF_INET) {
            r.type = "A";
            inet_ntop(AF_INET,
                      &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr,
                      buf, sizeof(buf));
        } else {
            r.type = "AAAA";
            inet_ntop(AF_INET6,
                      &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr,
                      buf, sizeof(buf));
        }
        r.value = buf;
        records.push_back(r);
    }
    freeaddrinfo(res);
    return records;
}

// ── lookupRaw ────────────────────────────────────────────────────────────────
/**
 * @brief Send a raw UDP DNS query to DNS_SERVER and parse the response.
 * @param domain  Domain name
 * @param qtype   QTYPE_MX or QTYPE_NS
 * @return        Vector of DnsRecord
 */
std::vector<DnsRecord> DnsResolver::lookupRaw(const std::string& domain,
                                               uint16_t qtype) const {
    std::vector<DnsRecord> records;

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) return records;

    struct timeval tv { DNS_TIMEOUT_SEC, 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_port   = htons(DNS_PORT);
    inet_pton(AF_INET, DNS_SERVER, &srv.sin_addr);

    uint8_t queryBuf[512];
    int queryLen = buildDnsQuery(domain, qtype, queryBuf, sizeof(queryBuf));
    if (queryLen < 0) { close(sock); return records; }

    sendto(sock, queryBuf, queryLen, 0,
           reinterpret_cast<sockaddr*>(&srv), sizeof(srv));

    uint8_t resp[1024];
    ssize_t n = recv(sock, resp, sizeof(resp), 0);
    close(sock);

    if (n < 12) return records; // minimum DNS header is 12 bytes

    uint16_t anCount = (resp[6] << 8) | resp[7];
    if (anCount == 0) return records;

    // Skip the question section
    size_t pos = 12;
    // skip QNAME
    std::string dummy = parseDnsName(resp, n, pos);
    pos += 4; // skip QTYPE + QCLASS

    for (uint16_t i = 0; i < anCount && pos + 10 < static_cast<size_t>(n); ++i) {
        DnsRecord r;
        parseDnsName(resp, n, pos); // skip answer name
        uint16_t rtype = (resp[pos] << 8) | resp[pos + 1]; pos += 2;
        pos += 2; // class
        uint32_t ttl = (resp[pos] << 24) | (resp[pos+1] << 16) |
                       (resp[pos+2] <<  8) |  resp[pos+3]; pos += 4;
        uint16_t rdLen = (resp[pos] << 8) | resp[pos + 1]; pos += 2;
        r.ttl = ttl;

        if (rtype == QTYPE_MX && rdLen > 2) {
            pos += 2; // skip preference
            size_t namePos = pos;
            r.type  = "MX";
            r.value = parseDnsName(resp, n, namePos);
            pos += rdLen - 2;
        } else if (rtype == QTYPE_NS) {
            size_t namePos = pos;
            r.type  = "NS";
            r.value = parseDnsName(resp, n, namePos);
            pos += rdLen;
        } else {
            pos += rdLen;
            continue;
        }
        records.push_back(r);
    }
    return records;
}

// ── lookupPtr ────────────────────────────────────────────────────────────────
/**
 * @brief Reverse DNS lookup for an IP address.
 * @param ip  IPv4 or IPv6 string
 * @return    DnsRecord with type "PTR"
 */
DnsRecord DnsResolver::lookupPtr(const std::string& ip) const {
    DnsRecord r;
    r.type = "PTR";

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);

    char host[NI_MAXHOST];
    if (getnameinfo(reinterpret_cast<sockaddr*>(&sa), sizeof(sa),
                    host, NI_MAXHOST, nullptr, 0, 0) == 0) {
        r.value = host;
    } else {
        r.value = "(no PTR)";
    }
    return r;
}

// ── resolve ──────────────────────────────────────────────────────────────────
/**
 * @brief Perform all record types for @p domain and measure timing.
 * @param domain  Target domain
 * @return        DnsResult with all records and response time
 */
DnsResult DnsResolver::resolve(const std::string& domain) {
    DnsResult result;
    result.domain = domain;

    auto t0 = std::chrono::steady_clock::now();

    auto aRecords = lookupA(domain);
    result.records.insert(result.records.end(), aRecords.begin(), aRecords.end());

    auto mxRecords = lookupRaw(domain, QTYPE_MX);
    result.records.insert(result.records.end(), mxRecords.begin(), mxRecords.end());

    auto nsRecords = lookupRaw(domain, QTYPE_NS);
    result.records.insert(result.records.end(), nsRecords.begin(), nsRecords.end());

    // PTR lookup using first A record
    for (const auto& r : aRecords) {
        if (r.type == "A") {
            result.records.push_back(lookupPtr(r.value));
            break;
        }
    }

    auto t1 = std::chrono::steady_clock::now();
    result.responseTime =
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0);
    result.success = !result.records.empty();

    return result;
}

// ── printResult ──────────────────────────────────────────────────────────────
/**
 * @brief Print the DNS result table to stdout.
 * @param result  Output of resolve()
 */
void DnsResolver::printResult(const DnsResult& result) const {
    std::cout << "\n[DNS] " << result.domain
              << " (query time: " << result.responseTime.count() << " ms)\n";

    const int W_TYPE = 8;
    const int W_VAL  = 50;
    const int W_TTL  = 10;

    auto line = [&]() {
        std::cout << '+' << std::string(W_TYPE, '-')
                  << '+' << std::string(W_VAL,  '-')
                  << '+' << std::string(W_TTL,  '-') << "+\n";
    };

    line();
    std::cout << '|' << std::left
              << std::setw(W_TYPE) << " Type"
              << '|' << std::setw(W_VAL)  << " Value"
              << '|' << std::setw(W_TTL)  << " TTL" << "|\n";
    line();

    if (result.records.empty()) {
        std::cout << "|  (no records found)                                            |\n";
    }
    for (const auto& r : result.records) {
        std::cout << '|' << std::left
                  << std::setw(W_TYPE) << (' ' + r.type)
                  << '|' << std::setw(W_VAL)  << (' ' + r.value)
                  << '|' << std::setw(W_TTL)
                  << (' ' + std::to_string(r.ttl)) << "|\n";
    }
    line();
}

} // namespace NetAdmin
