/*
 * snmp_poller.cpp
 * ---------------
 * Uses the net-snmp library to poll standard OIDs from a target device.
 * Displays a live ncurses health dashboard that refreshes every 5 seconds.
 * Alerts when CPU load exceeds 80% or memory usage exceeds 90%.
 *
 * Requires: net-snmp-dev library
 */

#include "snmp_poller.h"

#include <iostream>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <thread>
#include <chrono>
#include <csignal>

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>

#include <ncurses.h>

namespace NetAdmin {

static volatile bool g_snmpRunning = true;
static void snmpSigHandler(int) { g_snmpRunning = false; }

// ── getOidLong ────────────────────────────────────────────────────────────────
/**
 * @brief Fetch a single OID value from an open SNMP session as a long.
 * @param sess    Pointer to an open snmp_session (void* for API compat.)
 * @param oidStr  Dotted OID string, e.g. ".1.3.6.1.2.1.1.3.0"
 * @return        OID integer value, or -1 on error
 */
long SnmpPoller::getOidLong(void* sessVoid, const char* oidStr) const {
    struct snmp_session* sess =
        reinterpret_cast<struct snmp_session*>(sessVoid);

    struct snmp_pdu* pdu     = snmp_pdu_create(SNMP_MSG_GET);
    oid    anOid[MAX_OID_LEN];
    size_t anOidLen = MAX_OID_LEN;

    if (!snmp_parse_oid(oidStr, anOid, &anOidLen)) {
        snmp_free_pdu(pdu);
        return -1;
    }
    snmp_add_null_var(pdu, anOid, anOidLen);

    struct snmp_pdu* response = nullptr;
    int status = snmp_synch_response(sess, pdu, &response);

    long value = -1;
    if (status == STAT_SUCCESS && response &&
        response->errstat == SNMP_ERR_NOERROR) {
        for (struct variable_list* vars = response->variables;
             vars; vars = vars->next_variable) {
            if (vars->type == ASN_INTEGER ||
                vars->type == ASN_TIMETICKS ||
                vars->type == ASN_GAUGE ||
                vars->type == ASN_COUNTER) {
                value = *vars->val.integer;
            }
        }
    }
    if (response) snmp_free_pdu(response);
    return value;
}

// ── poll ─────────────────────────────────────────────────────────────────────
/**
 * @brief Poll all health OIDs from a device.
 * @param ip         Target device IP
 * @param community  SNMP v2c community string
 * @return           Populated DeviceHealth struct
 */
DeviceHealth SnmpPoller::poll(const std::string& ip,
                               const std::string& community) {
    DeviceHealth health;
    health.ip        = ip;
    health.community = community;

    // Initialize net-snmp
    init_snmp("netadmin");

    struct snmp_session session;
    snmp_sess_init(&session);
    session.version       = SNMP_VERSION_2c;
    session.peername      = const_cast<char*>(ip.c_str());
    session.community     =
        reinterpret_cast<u_char*>(const_cast<char*>(community.c_str()));
    session.community_len = community.size();
    session.timeout       = 1000000; // 1 second in microseconds
    session.retries       = 1;

    SOCK_STARTUP;
    struct snmp_session* ss = snmp_open(&session);
    if (!ss) {
        std::cerr << "[!] SNMP session open failed for " << ip << "\n";
        health.reachable = false;
        return health;
    }
    health.reachable = true;

    // CPU load: UCD-SNMP returns it as a float string × 100
    long cpuRaw = getOidLong(ss, OID_CPU_LOAD);
    health.cpuLoadPercent = (cpuRaw >= 0) ? cpuRaw / 100.0 : 0.0;

    // Memory
    long memTotal = getOidLong(ss, OID_MEM_TOTAL);
    long memFree  = getOidLong(ss, OID_MEM_FREE);
    if (memTotal > 0 && memFree >= 0) {
        health.memUsedPercent =
            100.0 * (memTotal - memFree) / static_cast<double>(memTotal);
    }

    health.ifSpeedBps   = getOidLong(ss, OID_IF_SPEED);
    health.uptimeSeconds = getOidLong(ss, OID_UPTIME) / 100; // centiseconds → s

    snmp_close(ss);
    SOCK_CLEANUP;
    return health;
}

// ── renderDashboard ───────────────────────────────────────────────────────────
/**
 * @brief Draw an ncurses health panel for the given device.
 * @param health  Populated DeviceHealth struct
 */
void SnmpPoller::renderDashboard(const DeviceHealth& health) const {
    clear();
    int row = 1;

    auto bar = [](double pct, int width = 20) -> std::string {
        int filled = static_cast<int>(pct / 100.0 * width);
        return '[' + std::string(filled, '#') +
               std::string(width - filled, '.') + ']';
    };

    mvprintw(row++, 2, "=== SNMP Device Health Dashboard ===");
    mvprintw(row++, 2, "Device  : %s", health.ip.c_str());
    mvprintw(row++, 2, "Community: %s", health.community.c_str());
    row++;

    if (!health.reachable) {
        attron(COLOR_PAIR(2));
        mvprintw(row++, 2, "[!] Device unreachable");
        attroff(COLOR_PAIR(2));
        refresh();
        return;
    }

    // CPU
    bool cpuAlert = health.cpuLoadPercent > CPU_ALERT_THRESHOLD;
    if (cpuAlert) attron(COLOR_PAIR(2));
    mvprintw(row++, 2, "CPU Load : %5.1f%%  %s%s",
             health.cpuLoadPercent,
             bar(health.cpuLoadPercent).c_str(),
             cpuAlert ? "  [!] HIGH" : "");
    if (cpuAlert) attroff(COLOR_PAIR(2));

    // Memory
    bool memAlert = health.memUsedPercent > MEM_ALERT_THRESHOLD;
    if (memAlert) attron(COLOR_PAIR(2));
    mvprintw(row++, 2, "Mem Used : %5.1f%%  %s%s",
             health.memUsedPercent,
             bar(health.memUsedPercent).c_str(),
             memAlert ? "  [!] HIGH" : "");
    if (memAlert) attroff(COLOR_PAIR(2));

    // Interface speed
    double mbps = health.ifSpeedBps / 1e6;
    mvprintw(row++, 2, "IF Speed : %.0f Mbps", mbps);

    // Uptime
    long days  = health.uptimeSeconds / 86400;
    long hours = (health.uptimeSeconds % 86400) / 3600;
    long mins  = (health.uptimeSeconds % 3600)  / 60;
    mvprintw(row++, 2, "Uptime   : %ldd %ldh %ldm", days, hours, mins);

    row++;
    mvprintw(row++, 2, "Press Ctrl-C to exit. Refreshing every 5s...");
    refresh();
}

// ── pollAndDisplay ────────────────────────────────────────────────────────────
/**
 * @brief Poll and display an ncurses dashboard, refreshing every 5 seconds.
 * @param ip         Target IP
 * @param community  SNMP community string
 */
void SnmpPoller::pollAndDisplay(const std::string& ip,
                                 const std::string& community) {
    signal(SIGINT, snmpSigHandler);

    initscr();
    start_color();
    init_pair(1, COLOR_GREEN,  COLOR_BLACK);
    init_pair(2, COLOR_RED,    COLOR_BLACK);
    noecho();
    cbreak();
    curs_set(0);

    while (g_snmpRunning) {
        DeviceHealth health = poll(ip, community);
        renderDashboard(health);
        for (int i = 0; i < 50 && g_snmpRunning; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    endwin();
}

} // namespace NetAdmin
