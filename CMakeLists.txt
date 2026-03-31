cmake_minimum_required(VERSION 3.16)
project(NetAdminPro VERSION 1.0 LANGUAGES CXX)

# ── C++17 standard ──────────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ── Compiler flags ───────────────────────────────────────────────────────────
add_compile_options(-Wall -Wextra -O2)

# ── Find required libraries ──────────────────────────────────────────────────
find_package(Threads REQUIRED)   # pthread

# libpcap
find_library(PCAP_LIB pcap REQUIRED)
find_path(PCAP_INCLUDE pcap.h REQUIRED)

# net-snmp
find_library(SNMP_LIB netsnmp REQUIRED)
find_path(SNMP_INCLUDE net-snmp/net-snmp-config.h)

# libcurl
find_package(CURL REQUIRED)

# ncurses
find_package(Curses REQUIRED)

# ── Source files ─────────────────────────────────────────────────────────────
set(SOURCES
    main.cpp
    src/network_scanner.cpp
    src/packet_analyzer.cpp
    src/firewall_manager.cpp
    src/dhcp_monitor.cpp
    src/dns_resolver.cpp
    src/snmp_poller.cpp
    src/bandwidth_monitor.cpp
    src/vpn_checker.cpp
    src/vuln_scanner.cpp
    src/report_generator.cpp
)

# ── Include directories ───────────────────────────────────────────────────────
include_directories(
    include
    ${PCAP_INCLUDE}
    ${SNMP_INCLUDE}
    ${CURL_INCLUDE_DIRS}
    ${CURSES_INCLUDE_DIR}
)

# ── Build target ─────────────────────────────────────────────────────────────
add_executable(netadmin ${SOURCES})

target_link_libraries(netadmin
    ${PCAP_LIB}
    ${SNMP_LIB}
    ${CURL_LIBRARIES}
    ${CURSES_LIBRARIES}
    Threads::Threads
)
