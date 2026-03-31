#pragma once
/*
 * firewall_manager.h
 * ------------------
 * Declares the FirewallManager class.
 * Provides an interactive menu to build and apply iptables rules,
 * and persists them to /etc/netadmin/rules.conf.
 */

#include <string>
#include <vector>

namespace NetAdmin {

/// A single firewall rule.
struct FirewallRule {
    enum class Action { ALLOW, BLOCK };
    enum class Target { IP, PORT };

    Action action;
    Target target;
    std::string value;   ///< IP address or port number string
    std::string comment; ///< human-readable description
};

class FirewallManager {
public:
    /**
     * @brief Launch the interactive firewall menu.
     *        Handles ALLOW/BLOCK IP, ALLOW/BLOCK PORT,
     *        list rules, and flush all.
     */
    void runMenu();

    /**
     * @brief Load persisted rules from /etc/netadmin/rules.conf.
     */
    void loadRules();

    /**
     * @brief Save current in-memory rules to disk.
     */
    void saveRules() const;

    /**
     * @brief Pretty-print the current ruleset as a table.
     */
    void printRules() const;

private:
    std::vector<FirewallRule> rules_;

    /// Execute an iptables command; returns true on success.
    bool applyIptables(const std::string& cmd) const;

    void allowIp(const std::string& ip);
    void blockIp(const std::string& ip);
    void allowPort(int port, const std::string& proto = "tcp");
    void blockPort(int port, const std::string& proto = "tcp");
    void flushRules();

    static constexpr const char* RULES_PATH = "/etc/netadmin/rules.conf";
};

} // namespace NetAdmin
