/*
 * firewall_manager.cpp
 * --------------------
 * Interactive iptables rule manager.
 * Rules are applied immediately via system() and persisted to
 * /etc/netadmin/rules.conf for recovery across sessions.
 *
 * Requires root privileges for iptables commands.
 */

#include "firewall_manager.h"

#include <iostream>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <cstdlib>
#include <filesystem>
#include <cstring>

namespace NetAdmin {

// ── applyIptables ─────────────────────────────────────────────────────────────
/**
 * @brief Execute an iptables command via system().
 * @param cmd  Full iptables command string (without "iptables ")
 * @return     true if the command returns exit code 0
 */
bool FirewallManager::applyIptables(const std::string& cmd) const {
    std::string full = "iptables " + cmd + " 2>&1";
    int ret = system(full.c_str());
    if (ret != 0) {
        std::cerr << "[!] iptables command failed (code " << ret << ").\n"
                  << "    Hint: Run as root — sudo ./netadmin\n";
        return false;
    }
    return true;
}

// ── allowIp ──────────────────────────────────────────────────────────────────
/**
 * @brief Add an ACCEPT rule for @p ip in both INPUT and OUTPUT chains.
 * @param ip  IPv4 address to allow
 */
void FirewallManager::allowIp(const std::string& ip) {
    applyIptables("-A INPUT  -s " + ip + " -j ACCEPT");
    applyIptables("-A OUTPUT -d " + ip + " -j ACCEPT");
    rules_.push_back({FirewallRule::Action::ALLOW,
                      FirewallRule::Target::IP, ip,
                      "Allow IP " + ip});
    std::cout << "[+] Allowed IP: " << ip << "\n";
}

// ── blockIp ───────────────────────────────────────────────────────────────────
/**
 * @brief Add a DROP rule for @p ip in both INPUT and FORWARD chains.
 * @param ip  IPv4 address to block
 */
void FirewallManager::blockIp(const std::string& ip) {
    applyIptables("-A INPUT   -s " + ip + " -j DROP");
    applyIptables("-A FORWARD -s " + ip + " -j DROP");
    rules_.push_back({FirewallRule::Action::BLOCK,
                      FirewallRule::Target::IP, ip,
                      "Block IP " + ip});
    std::cout << "[+] Blocked IP: " << ip << "\n";
}

// ── allowPort ────────────────────────────────────────────────────────────────
/**
 * @brief Add an ACCEPT rule for @p port on @p proto.
 * @param port   TCP/UDP port number
 * @param proto  "tcp" or "udp"
 */
void FirewallManager::allowPort(int port, const std::string& proto) {
    std::string portStr = std::to_string(port);
    applyIptables("-A INPUT -p " + proto + " --dport " + portStr + " -j ACCEPT");
    rules_.push_back({FirewallRule::Action::ALLOW,
                      FirewallRule::Target::PORT, portStr,
                      "Allow " + proto + "/" + portStr});
    std::cout << "[+] Allowed port: " << proto << "/" << portStr << "\n";
}

// ── blockPort ────────────────────────────────────────────────────────────────
/**
 * @brief Add a DROP rule for @p port on @p proto.
 * @param port   TCP/UDP port number
 * @param proto  "tcp" or "udp"
 */
void FirewallManager::blockPort(int port, const std::string& proto) {
    std::string portStr = std::to_string(port);
    applyIptables("-A INPUT -p " + proto + " --dport " + portStr + " -j DROP");
    rules_.push_back({FirewallRule::Action::BLOCK,
                      FirewallRule::Target::PORT, portStr,
                      "Block " + proto + "/" + portStr});
    std::cout << "[+] Blocked port: " << proto << "/" << portStr << "\n";
}

// ── flushRules ────────────────────────────────────────────────────────────────
/**
 * @brief Flush all iptables rules (iptables -F) and clear in-memory list.
 */
void FirewallManager::flushRules() {
    applyIptables("-F");
    rules_.clear();
    std::cout << "[+] All rules flushed.\n";
}

// ── loadRules ────────────────────────────────────────────────────────────────
/**
 * @brief Load persisted rules from RULES_PATH into rules_ vector.
 *        Each line format: ACTION TARGET VALUE COMMENT
 */
void FirewallManager::loadRules() {
    std::ifstream f(RULES_PATH);
    if (!f.is_open()) return; // no existing file is fine

    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ss(line);
        std::string act, tgt, val, comment;
        ss >> act >> tgt >> val;
        std::getline(ss, comment);

        FirewallRule r;
        r.action  = (act == "ALLOW") ? FirewallRule::Action::ALLOW
                                     : FirewallRule::Action::BLOCK;
        r.target  = (tgt == "IP")    ? FirewallRule::Target::IP
                                     : FirewallRule::Target::PORT;
        r.value   = val;
        r.comment = comment;
        rules_.push_back(r);
    }
    std::cout << "[*] Loaded " << rules_.size() << " rule(s) from "
              << RULES_PATH << "\n";
}

// ── saveRules ────────────────────────────────────────────────────────────────
/**
 * @brief Write current rules_ to RULES_PATH.
 */
void FirewallManager::saveRules() const {
    // Ensure directory exists
    std::filesystem::create_directories("/etc/netadmin");

    std::ofstream f(RULES_PATH, std::ios::trunc);
    if (!f.is_open()) {
        std::cerr << "[!] Cannot write to " << RULES_PATH
                  << " — check permissions.\n";
        return;
    }
    f << "# NetAdmin Pro firewall rules\n";
    for (const auto& r : rules_) {
        f << (r.action == FirewallRule::Action::ALLOW ? "ALLOW" : "BLOCK")
          << ' '
          << (r.target == FirewallRule::Target::IP ? "IP" : "PORT")
          << ' ' << r.value
          << ' ' << r.comment << '\n';
    }
    std::cout << "[+] Rules saved to " << RULES_PATH << "\n";
}

// ── printRules ────────────────────────────────────────────────────────────────
/**
 * @brief Display current rules as a formatted ASCII table.
 */
void FirewallManager::printRules() const {
    const int W_ACT  =  8;
    const int W_TGT  =  8;
    const int W_VAL  = 22;
    const int W_CMT  = 30;

    auto line = [&]() {
        std::cout << '+' << std::string(W_ACT, '-')
                  << '+' << std::string(W_TGT, '-')
                  << '+' << std::string(W_VAL, '-')
                  << '+' << std::string(W_CMT, '-') << "+\n";
    };

    line();
    std::cout << '|' << std::left
              << std::setw(W_ACT) << " Action"
              << '|' << std::setw(W_TGT) << " Target"
              << '|' << std::setw(W_VAL) << " Value"
              << '|' << std::setw(W_CMT) << " Comment" << "|\n";
    line();

    if (rules_.empty()) {
        std::cout << "|  (no rules defined)                                         |\n";
    }
    for (const auto& r : rules_) {
        std::cout << '|' << std::left
                  << std::setw(W_ACT)
                  << (' ' + std::string(r.action == FirewallRule::Action::ALLOW
                                        ? "ALLOW" : "BLOCK"))
                  << '|' << std::setw(W_TGT)
                  << (' ' + std::string(r.target == FirewallRule::Target::IP
                                        ? "IP" : "PORT"))
                  << '|' << std::setw(W_VAL) << (' ' + r.value)
                  << '|' << std::setw(W_CMT) << (' ' + r.comment) << "|\n";
    }
    line();
}

// ── runMenu ───────────────────────────────────────────────────────────────────
/**
 * @brief Interactive firewall management menu.
 *        Loops until the user chooses to return to main menu.
 */
void FirewallManager::runMenu() {
    loadRules();

    while (true) {
        std::cout << "\n=== Firewall Manager ===\n"
                  << " [1] Allow IP\n"
                  << " [2] Block IP\n"
                  << " [3] Allow Port\n"
                  << " [4] Block Port\n"
                  << " [5] List Rules\n"
                  << " [6] Flush All Rules\n"
                  << " [7] Save & Return\n"
                  << "Choice: ";

        int choice = 0;
        std::cin >> choice;
        std::cin.ignore();

        if (choice == 7) break;

        switch (choice) {
            case 1: {
                std::string ip;
                std::cout << "Enter IP to allow: ";
                std::cin >> ip; std::cin.ignore();
                allowIp(ip);
                break;
            }
            case 2: {
                std::string ip;
                std::cout << "Enter IP to block: ";
                std::cin >> ip; std::cin.ignore();
                blockIp(ip);
                break;
            }
            case 3: {
                int port; std::string proto;
                std::cout << "Port number: ";  std::cin >> port;
                std::cout << "Protocol (tcp/udp): "; std::cin >> proto;
                std::cin.ignore();
                allowPort(port, proto);
                break;
            }
            case 4: {
                int port; std::string proto;
                std::cout << "Port number: ";  std::cin >> port;
                std::cout << "Protocol (tcp/udp): "; std::cin >> proto;
                std::cin.ignore();
                blockPort(port, proto);
                break;
            }
            case 5:
                printRules();
                break;
            case 6:
                flushRules();
                break;
            default:
                std::cout << "[!] Invalid choice.\n";
        }
    }
    saveRules();
}

} // namespace NetAdmin
