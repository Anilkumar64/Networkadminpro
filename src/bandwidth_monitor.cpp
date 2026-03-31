/*
 * bandwidth_monitor.cpp
 * ----------------------
 * Reads /proc/net/dev once per second to compute RX/TX throughput.
 * Maintains a rolling 60-second history and draws a live ncurses
 * ASCII bar chart that updates in-place. Press 'q' to exit.
 */

#include "bandwidth_monitor.h"

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <algorithm>
#include <chrono>
#include <thread>
#include <csignal>
#include <cstring>

#include <ncurses.h>

namespace NetAdmin {

static volatile bool g_bwRunning = true;
static void bwSigHandler(int) { g_bwRunning = false; }

// ── fmtRate ──────────────────────────────────────────────────────────────────
/**
 * @brief Convert bytes-per-second to a human-readable string.
 * @param bps  Bytes per second
 * @return     String like "1.23 MB/s" or "512.0 KB/s"
 */
std::string BandwidthMonitor::fmtRate(long bps) const {
    if (bps >= 1024 * 1024)
        return std::to_string(static_cast<int>(bps / (1024 * 1024))) + " MB/s";
    if (bps >= 1024)
        return std::to_string(static_cast<int>(bps / 1024)) + " KB/s";
    return std::to_string(bps) + " B/s";
}

// ── readCounters ─────────────────────────────────────────────────────────────
/**
 * @brief Parse /proc/net/dev for the given interface's byte counters.
 * @param iface  Interface name, e.g. "eth0"
 * @return       {rxBytes, txBytes}, or {-1,-1} if interface not found
 */
std::pair<long,long> BandwidthMonitor::readCounters(const std::string& iface) const {
    std::ifstream f("/proc/net/dev");
    if (!f.is_open()) {
        std::cerr << "[!] Cannot open /proc/net/dev\n";
        return {-1, -1};
    }

    std::string line;
    while (std::getline(f, line)) {
        // Lines look like:  "  eth0: 12345 ..."
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;

        std::string name = line.substr(0, colon);
        // Trim whitespace from name
        name.erase(0, name.find_first_not_of(" \t"));
        name.erase(name.find_last_not_of(" \t") + 1);

        if (name != iface) continue;

        std::istringstream ss(line.substr(colon + 1));
        long rxBytes, rxPackets, rxErr, rxDrop, rxFifo, rxFrame, rxComp, rxMcast;
        long txBytes;
        ss >> rxBytes >> rxPackets >> rxErr >> rxDrop
           >> rxFifo >> rxFrame >> rxComp >> rxMcast
           >> txBytes;
        return {rxBytes, txBytes};
    }
    return {-1, -1};
}

// ── renderChart ───────────────────────────────────────────────────────────────
/**
 * @brief Redraw the ncurses interface with the latest sample and history.
 * @param iface    Interface name
 * @param current  Latest BwSample (current RX/TX rates)
 */
void BandwidthMonitor::renderChart(const std::string& iface,
                                    const BwSample& current) const {
    clear();
    int row = 1;

    mvprintw(row++, 2, "=== Bandwidth Monitor: %s ===", iface.c_str());
    mvprintw(row++, 2, "Press 'q' or Ctrl-C to exit");
    row++;
    mvprintw(row++, 2, "RX: %-12s  TX: %-12s",
             fmtRate(current.rxBytesPerSec).c_str(),
             fmtRate(current.txBytesPerSec).c_str());
    row++;

    // Find max for scaling
    long maxRate = 1024; // minimum scale: 1 KB/s
    for (const auto& s : history_) {
        maxRate = std::max(maxRate, std::max(s.rxBytesPerSec, s.txBytesPerSec));
    }

    const int BAR_WIDTH = 40;
    mvprintw(row++, 2, "Last %zu seconds  (max: %s per bar):",
             history_.size(), fmtRate(maxRate).c_str());

    // RX bar chart
    mvprintw(row++, 2, "RX |");
    int col = 6;
    for (const auto& s : history_) {
        int filled = static_cast<int>(
            static_cast<double>(s.rxBytesPerSec) / maxRate * BAR_WIDTH);
        filled = std::min(filled, BAR_WIDTH);
        attron(COLOR_PAIR(1));
        mvprintw(row - 1, col++, filled > 0 ? "#" : " ");
        attroff(COLOR_PAIR(1));
    }
    mvprintw(row - 1, col, "|");

    // TX bar chart
    row++;
    mvprintw(row++, 2, "TX |");
    col = 6;
    for (const auto& s : history_) {
        int filled = static_cast<int>(
            static_cast<double>(s.txBytesPerSec) / maxRate * BAR_WIDTH);
        filled = std::min(filled, BAR_WIDTH);
        attron(COLOR_PAIR(2));
        mvprintw(row - 1, col++, filled > 0 ? "#" : " ");
        attroff(COLOR_PAIR(2));
    }
    mvprintw(row - 1, col, "|");

    refresh();
}

// ── startMonitor ─────────────────────────────────────────────────────────────
/**
 * @brief Start live bandwidth monitoring.
 *        Reads /proc/net/dev every second and updates the ncurses display.
 *        Exits on 'q' keypress or Ctrl-C.
 * @param iface  Network interface name, e.g. "eth0"
 */
void BandwidthMonitor::startMonitor(const std::string& iface) {
    signal(SIGINT, bwSigHandler);

    // Verify interface exists
    auto [rx0, tx0] = readCounters(iface);
    if (rx0 < 0) {
        std::cerr << "[!] Interface '" << iface << "' not found in /proc/net/dev.\n"
                  << "    Available interfaces:\n";
        std::ifstream f("/proc/net/dev");
        std::string line;
        std::getline(f, line); std::getline(f, line); // skip 2 header lines
        while (std::getline(f, line)) {
            size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string name = line.substr(0, colon);
            name.erase(0, name.find_first_not_of(" \t"));
            std::cout << "    - " << name << "\n";
        }
        return;
    }

    initscr();
    start_color();
    init_pair(1, COLOR_GREEN, COLOR_BLACK);
    init_pair(2, COLOR_CYAN,  COLOR_BLACK);
    noecho();
    cbreak();
    nodelay(stdscr, TRUE);
    curs_set(0);

    long prevRx = rx0, prevTx = tx0;

    while (g_bwRunning) {
        std::this_thread::sleep_for(std::chrono::seconds(1));

        int ch = getch();
        if (ch == 'q' || ch == 'Q') break;

        auto [rx, tx] = readCounters(iface);
        if (rx < 0) continue;

        BwSample sample;
        sample.rxBytesPerSec = rx - prevRx;
        sample.txBytesPerSec = tx - prevTx;
        prevRx = rx; prevTx = tx;

        // Negative values happen after counter wrap — clamp to 0
        if (sample.rxBytesPerSec < 0) sample.rxBytesPerSec = 0;
        if (sample.txBytesPerSec < 0) sample.txBytesPerSec = 0;

        history_.push_back(sample);
        if (static_cast<int>(history_.size()) > HISTORY_SIZE)
            history_.erase(history_.begin());

        renderChart(iface, sample);
    }
    endwin();
}

} // namespace NetAdmin
