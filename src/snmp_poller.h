#pragma once
/*
 * snmp_poller.h
 * -------------
 * Declares the SnmpPoller class.
 * Uses net-snmp to query CPU, memory, interface, and uptime OIDs
 * from a remote device and display results in an ncurses dashboard.
 */

#include <string>

namespace NetAdmin {

/// Health snapshot for one SNMP-polled device.
struct DeviceHealth {
    std::string ip;
    std::string community;
    double  cpuLoadPercent{0.0};
    double  memUsedPercent{0.0};
    long    ifSpeedBps{0};
    long    uptimeSeconds{0};
    bool    reachable{false};
};

class SnmpPoller {
public:
    /**
     * @brief Poll a device and display an ncurses health dashboard.
     * @param ip         Target device IP address
     * @param community  SNMP community string (e.g. "public")
     */
    void pollAndDisplay(const std::string& ip,
                        const std::string& community);

    /**
     * @brief Query the device once; fills and returns DeviceHealth.
     * @param ip         Target device IP address
     * @param community  SNMP community string
     * @return           Populated DeviceHealth struct
     */
    DeviceHealth poll(const std::string& ip,
                      const std::string& community);

private:
    /// Fetch a single OID value as a long integer.
    long getOidLong(void* session, const char* oidStr) const;

    /// Render the ncurses dashboard panel for @p health.
    void renderDashboard(const DeviceHealth& health) const;

    // Standard OID strings
    static constexpr const char* OID_CPU_LOAD  =
        ".1.3.6.1.4.1.2021.10.1.3.1";   // UCD-SNMP MIB: 1-min load
    static constexpr const char* OID_MEM_TOTAL =
        ".1.3.6.1.4.1.2021.4.5.0";
    static constexpr const char* OID_MEM_FREE  =
        ".1.3.6.1.4.1.2021.4.11.0";
    static constexpr const char* OID_IF_SPEED  =
        ".1.3.6.1.2.1.2.2.1.5.1";       // ifSpeed on interface 1
    static constexpr const char* OID_UPTIME    =
        ".1.3.6.1.2.1.1.3.0";           // sysUpTime

    static constexpr double CPU_ALERT_THRESHOLD = 80.0;
    static constexpr double MEM_ALERT_THRESHOLD = 90.0;
};

} // namespace NetAdmin
