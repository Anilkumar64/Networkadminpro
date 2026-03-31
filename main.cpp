/*
 * PROJECT  : NetAdmin Pro — Network Administration Toolkit
 * TECH     : C++17, libpcap, net-snmp, ncurses, POSIX sockets, pthread
 * FEATURES : Network scanning, packet analysis, firewall management,
 *            DHCP monitoring, DNS testing, SNMP polling, bandwidth
 *            monitoring, VPN checking, vulnerability scanning, reporting
 * LINES    : ~3000 LOC
 * PURPOSE  : Fresher portfolio project demonstrating core Network
 *            Administration skills in systems-level C++
 *
 * BUILD    : See README.md
 * RUN      : sudo ./netadmin   (root required for raw sockets)
 */

#include <iostream>
#include <string>
#include <limits>

#include "src/network_scanner.h"
#include "src/packet_analyzer.h"
#include "src/firewall_manager.h"
#include "src/dhcp_monitor.h"
#include "src/dns_resolver.h"
#include "src/snmp_poller.h"
#include "src/bandwidth_monitor.h"
#include "src/vpn_checker.h"
#include "src/vuln_scanner.h"
#include "src/report_generator.h"

using namespace NetAdmin;

// ── Session state (accumulates data across module calls) ─────────────────────
static SessionData g_session;

// ── printBanner ───────────────────────────────────────────────────────────────
/**
 * @brief Print the NetAdmin Pro ASCII art banner to stdout.
 */
static void printBanner()
{
    std::cout << R"(
  ███╗   ██╗███████╗████████╗ █████╗ ██████╗ ███╗   ███╗██╗███╗   ██╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗████╗ ████║██║████╗  ██║
  ██╔██╗ ██║█████╗     ██║   ███████║██║  ██║██╔████╔██║██║██╔██╗ ██║
  ██║╚██╗██║██╔══╝     ██║   ██╔══██║██║  ██║██║╚██╔╝██║██║██║╚██╗██║
  ██║ ╚████║███████╗   ██║   ██║  ██║██████╔╝██║ ╚═╝ ██║██║██║ ╚████║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═════╝ ╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝
               P R O  —  Network Administration Toolkit v1.0
)" << "\n";
}

// ── printMenu ────────────────────────────────────────────────────────────────
/**
 * @brief Display the numbered main menu.
 */
static void printMenu()
{
    std::cout << "  +-----------------------------------------------+\n"
              << "  |  [1]  Network Scanner      [6]  SNMP Poller   |\n"
              << "  |  [2]  Packet Analyzer      [7]  Bandwidth Mon |\n"
              << "  |  [3]  Firewall Manager     [8]  VPN Checker   |\n"
              << "  |  [4]  DHCP Monitor         [9]  Vuln Scanner  |\n"
              << "  |  [5]  DNS Resolver         [10] Gen Report    |\n"
              << "  |  [0]  Exit                                     |\n"
              << "  +-----------------------------------------------+\n"
              << "  Choice: ";
}

// ── Module 1: Network Scanner ─────────────────────────────────────────────────
/**
 * @brief Prompt user for an IP range and run a multi-threaded scan.
 */
static void runNetworkScanner()
{
    std::string range;
    std::cout << "Enter IP range (e.g. 192.168.1.1-254): ";
    std::cin >> range;
    std::cin.ignore();

    NetworkScanner scanner;
    auto results = scanner.scan(range);
    scanner.printResults(results);

    // Store in session
    g_session.scanResults.insert(g_session.scanResults.end(),
                                 results.begin(), results.end());
}

// ── Module 2: Packet Analyzer ─────────────────────────────────────────────────
/**
 * @brief Prompt for a network interface and start live packet capture.
 */
static void runPacketAnalyzer()
{
    std::string iface;
    std::cout << "Enter interface name (e.g. eth0): ";
    std::cin >> iface;
    std::cin.ignore();

    PacketAnalyzer analyzer;
    analyzer.startCapture(iface);
}

// ── Module 3: Firewall Manager ────────────────────────────────────────────────
/**
 * @brief Launch the interactive firewall rule management menu.
 */
static void runFirewallManager()
{
    FirewallManager fw;
    fw.runMenu();
}

// ── Module 4: DHCP Monitor ────────────────────────────────────────────────────
/**
 * @brief Prompt for an interface and start DHCP packet monitoring.
 */
static void runDhcpMonitor()
{
    std::string iface;
    std::cout << "Enter interface name (e.g. eth0): ";
    std::cin >> iface;
    std::cin.ignore();

    DhcpMonitor monitor;
    monitor.startMonitor(iface);
}

// ── Module 5: DNS Resolver ────────────────────────────────────────────────────
/**
 * @brief Prompt for a domain name, resolve all record types, show results.
 */
static void runDnsResolver()
{
    std::string domain;
    std::cout << "Enter domain name (e.g. example.com): ";
    std::cin >> domain;
    std::cin.ignore();

    DnsResolver resolver;
    auto result = resolver.resolve(domain);
    resolver.printResult(result);

    g_session.dnsResults.push_back(result);
}

// ── Module 6: SNMP Poller ─────────────────────────────────────────────────────
/**
 * @brief Prompt for device IP and community string, launch ncurses dashboard.
 */
static void runSnmpPoller()
{
    std::string ip, community;
    std::cout << "Enter device IP: ";
    std::cin >> ip;
    std::cout << "Enter community string [public]: ";
    std::cin >> community;
    std::cin.ignore();
    if (community.empty())
        community = "public";

    SnmpPoller poller;
    poller.pollAndDisplay(ip, community);
}

// ── Module 7: Bandwidth Monitor ───────────────────────────────────────────────
/**
 * @brief Prompt for an interface and start the live bandwidth chart.
 */
static void runBandwidthMonitor()
{
    std::string iface;
    std::cout << "Enter interface name (e.g. eth0): ";
    std::cin >> iface;
    std::cin.ignore();

    BandwidthMonitor bwm;
    bwm.startMonitor(iface);
}

// ── Module 8: VPN Checker ─────────────────────────────────────────────────────
/**
 * @brief Prompt for VPN endpoint IP and port, run all VPN checks.
 */
static void runVpnChecker()
{
    std::string ip;
    int port = 1194; // Default OpenVPN UDP port (we test TCP here)
    std::cout << "Enter VPN server IP: ";
    std::cin >> ip;
    std::cout << "Enter VPN port [1194]: ";
    std::string portStr;
    std::cin >> portStr;
    std::cin.ignore();
    if (!portStr.empty())
    {
        try
        {
            port = std::stoi(portStr);
        }
        catch (...)
        {
            port = 1194;
        }
    }

    VpnChecker checker;
    auto status = checker.check(ip, port);
    checker.printStatus(status);

    g_session.vpnStatuses.push_back(status);
}

// ── Module 9: Vulnerability Scanner ──────────────────────────────────────────
/**
 * @brief Prompt for a target IP, scan for open services, print risk report.
 */
static void runVulnScanner()
{
    std::string target;
    std::cout << "Enter target IP: ";
    std::cin >> target;
    std::cin.ignore();

    VulnScanner scanner;
    auto entries = scanner.scan(target);
    scanner.printReport(entries);
    scanner.exportCsv(entries);

    // Append to session
    g_session.vulnEntries.insert(g_session.vulnEntries.end(),
                                 entries.begin(), entries.end());
}

// ── Module 10: Generate Report ────────────────────────────────────────────────
/**
 * @brief Compile all session data and write the report file.
 */
static void runReportGenerator()
{
    if (g_session.scanResults.empty() &&
        g_session.vulnEntries.empty() &&
        g_session.dnsResults.empty() &&
        g_session.vpnStatuses.empty())
    {
        std::cout << "[!] No session data to report. Run at least one module first.\n";
        return;
    }

    ReportGenerator gen;
    std::string path = gen.generate(g_session);
    gen.printSummary(path);
}

// ── main ─────────────────────────────────────────────────────────────────────
/**
 * @brief Entry point. Displays the banner and loops over the main menu
 *        until the user selects Exit (0).
 * @return  0 on clean exit
 */
int main()
{
    printBanner();

    while (true)
    {
        printMenu();

        int choice = -1;
        std::cin >> choice;

        // Guard against bad input
        if (std::cin.fail())
        {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "[!] Invalid input. Please enter a number.\n";
            continue;
        }
        std::cin.ignore();

        std::cout << "\n";

        switch (choice)
        {
        case 0:
            std::cout << "[*] Goodbye!\n";
            return 0;
        case 1:
            runNetworkScanner();
            break;
        case 2:
            runPacketAnalyzer();
            break;
        case 3:
            runFirewallManager();
            break;
        case 4:
            runDhcpMonitor();
            break;
        case 5:
            runDnsResolver();
            break;
        case 6:
            runSnmpPoller();
            break;
        case 7:
            runBandwidthMonitor();
            break;
        case 8:
            runVpnChecker();
            break;
        case 9:
            runVulnScanner();
            break;
        case 10:
            runReportGenerator();
            break;
        default:
            std::cout << "[!] Unknown option: " << choice
                      << ". Please choose 0-10.\n";
        }
        std::cout << "\n";
    }
}
