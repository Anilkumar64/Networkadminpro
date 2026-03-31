#pragma once
/*
 * bandwidth_monitor.h
 * -------------------
 * Declares the BandwidthMonitor class.
 * Reads /proc/net/dev every second to calculate RX/TX throughput
 * and draws a live ASCII bar chart using ncurses.
 */

#include <string>
#include <vector>
#include <utility>

namespace NetAdmin {

/// One second's bandwidth sample.
struct BwSample {
    long rxBytesPerSec{0};
    long txBytesPerSec{0};
};

class BandwidthMonitor {
public:
    /**
     * @brief Start live bandwidth monitoring for @p iface.
     *        Updates an ncurses bar-chart every second.
     *        Exits when the user presses 'q'.
     * @param iface  Interface name, e.g. "eth0"
     */
    void startMonitor(const std::string& iface);

    /**
     * @brief Read the current raw RX/TX byte counters from /proc/net/dev.
     * @param iface  Interface name
     * @return       {rxBytes, txBytes} or {-1,-1} on error
     */
    std::pair<long,long> readCounters(const std::string& iface) const;

private:
    std::vector<BwSample> history_;  ///< rolling window of samples

    /// Render the ncurses ASCII bar chart for one sample.
    void renderChart(const std::string& iface,
                     const BwSample& current) const;

    /// Format bytes-per-second as a human-readable string.
    std::string fmtRate(long bps) const;

    static constexpr int HISTORY_SIZE = 60; ///< keep last 60 seconds
};

} // namespace NetAdmin
