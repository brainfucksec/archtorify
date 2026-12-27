#!/usr/bin/env bash

################################################################################
#                                                                              #
# archtorify.sh                                                                #
#                                                                              #
# version: 1.30.1                                                              #
#                                                                              #
# Arch Linux - Transparent proxy through Tor                                   #
#                                                                              #
# Copyright (C) 2015-2022 brainf+ck                                            #
#                                                                              #
#                                                                              #
# GNU GENERAL PUBLIC LICENSE                                                   #
#                                                                              #
# This program is free software: you can redistribute it and/or modify         #
# it under the terms of the GNU General Public License as published by         #
# the Free Software Foundation, either version 3 of the License, or            #
# (at your option) any later version.                                          #
#                                                                              #
# This program is distributed in the hope that it will be useful,              #
# but WITHOUT ANY WARRANTY; without even the implied warranty of               #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the                #
# GNU General Public License for more details.                                 #
#                                                                              #
# You should have received a copy of the GNU General Public License            #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.        #
#                                                                              #
################################################################################


## General
#
# program information
readonly prog_name="archtorify"
readonly version="1.30.1"
readonly signature="Copyright (C) 2022 brainf+ck"
readonly git_url="https://github.com/brainfucksec/archtorify"

# set colors for stdout
export red="$(tput setaf 1)"
export green="$(tput setaf 2)"
export cyan="$(tput setaf 6)"
export white="$(tput setaf 7)"
export b="$(tput bold)"
export reset="$(tput sgr0)"


## Directories
readonly data_dir="/usr/share/archtorify/data"      # config files
readonly backup_dir="/var/lib/archtorify/backups"   # backups
readonly state_dir="${backup_dir}/session"


## Show program banner
banner() {
printf "${b}${cyan}
 _____         _   _           _ ___
|  _  |___ ___| |_| |_ ___ ___|_|  _|_ _
|     |  _|  _|   |  _| . |  _| |  _| | |
|__|__|_| |___|_|_|_| |___|_| |_|_| |_  |
                                    |___| v${version}

=[ Transparent proxy through Tor
=[ brainfucksec
${reset}\\n\\n"
}


## Print a message and exit with (1) when an error occurs
die() {
    printf "${red}%s${reset}\\n" "[ERROR] $*" >&2
    exit 1
}


## Print information
info() {
    printf "${b}${cyan}%s${reset} ${b}%s${reset}\\n" "::" "${@}"
}


## Print `OK` messages
msg() {
    printf "${b}${green}%s${reset} %s\\n\\n" "[OK]" "${@}"
}


## Check if the program run as a root
check_root() {
    if [[ "${UID}" -ne 0 ]]; then
        die "Please run this program as a root!"
    fi
}


## Display program version and license
print_version() {
    printf "%s\\n" "${prog_name} ${version}"
    printf "%s\\n" "${signature}"
    printf "%s\\n" "License GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>"
    printf "%s\\n" "This is free software: you are free to change and redistribute it."
    printf "%s\\n" "There is NO WARRANTY, to the extent permitted by law."
    exit 0
}


## Replace system files
#
# Replace a system file with its archtorify version.
#
# Usage: replace_file <default_file> <new_file>
#
# when <new_file> is a file in the /usr/share/archtorify/data "${data_dir}"
#
# e.g.: replace_file /etc/tor/torrc torrc
replace_file() {
    local default_file="$1"
    local new_file="$2"

    if ! cp "${data_dir}/${new_file}" "${default_file}"; then
        die "can't set '$1'"
    fi
}

save_original_file() {
    local original="$1"
    local saved="$2"
    local name="$3"

    if [[ -e "${original}" || -L "${original}" ]]; then
        if ! cp -a -- "${original}" "${saved}"; then
            die "can't backup '${original}'"
        fi
        printf "%s\n" "yes" > "${state_dir}/${name}.exists"
    else
        printf "%s\n" "no" > "${state_dir}/${name}.exists"
    fi
}

restore_original_file() {
    local saved="$1"
    local original="$2"
    local name="$3"
    local exists

    IFS= read -r exists < "${state_dir}/${name}.exists" || return 1
    if [[ "${exists}" == "yes" ]]; then
        rm -f -- "${original}" || return 1
        cp -a -- "${saved}" "${original}" || return 1
    else
        rm -f -- "${original}" || return 1
    fi
}

clear_iptables_table() {
    local table="$1"
    local chain

    if [[ "${table}" == "filter" ]]; then
        for chain in INPUT FORWARD OUTPUT; do
            iptables -P "${chain}" ACCEPT || return 1
        done
    fi

    iptables -t "${table}" -F || return 1
    iptables -t "${table}" -X || return 1
}

restore_iptables() {
    local snapshot="${state_dir}/iptables.v4"
    local current_rules
    local table

    iptables-restore < "${snapshot}" || return 1
    current_rules="$(iptables-save)" || return 1

    for table in nat filter; do
        if ! grep -Fxq "*${table}" "${snapshot}" &&
            grep -Fxq "*${table}" <<< "${current_rules}"; then
            clear_iptables_table "${table}" || return 1
        fi
    done
}

restore_state() {
    local ipv6_all
    local ipv6_default
    local tor_uid
    local tor_gid
    local tor_mode
    local tor_path

    [[ -f "${state_dir}/active" ]] || return 1

    if systemctl is-active --quiet tor.service; then
        systemctl stop tor.service || return 1
    fi

    restore_iptables || return 1
    ip6tables-restore < "${state_dir}/iptables.v6" || return 1

    restore_original_file "${state_dir}/torrc" /etc/tor/torrc torrc || return 1
    restore_original_file "${state_dir}/tor.service" \
        /usr/lib/systemd/system/tor.service tor_service || return 1
    systemctl --system daemon-reload || return 1

    if [[ -f "${state_dir}/resolv_conf.exists" ]]; then
        restore_original_file "${state_dir}/resolv.conf" /etc/resolv.conf resolv_conf || return 1
    fi

    IFS= read -r ipv6_all < "${state_dir}/ipv6-all.state" || return 1
    IFS= read -r ipv6_default < "${state_dir}/ipv6-default.state" || return 1
    sysctl -w "net.ipv6.conf.all.disable_ipv6=${ipv6_all}" >/dev/null || return 1
    sysctl -w "net.ipv6.conf.default.disable_ipv6=${ipv6_default}" >/dev/null || return 1

    [[ -d /var/lib/tor && -s "${state_dir}/tor-data-metadata" ]] || return 1
    while IFS= read -r -d '' tor_path &&
        IFS= read -r -d '' tor_uid &&
        IFS= read -r -d '' tor_gid &&
        IFS= read -r -d '' tor_mode; do
        tor_path="/var/lib/tor/${tor_path}"
        if [[ -e "${tor_path}" || -L "${tor_path}" ]]; then
            chown -h "${tor_uid}:${tor_gid}" -- "${tor_path}" || return 1
            if [[ ! -L "${tor_path}" ]]; then
                chmod "${tor_mode}" -- "${tor_path}" || return 1
            fi
        fi
    done < "${state_dir}/tor-data-metadata"

    rm -f -- "${state_dir}/active" || return 1
    rm -rf -- "${state_dir}" || return 1
}

check_firewall_backend() {
    local version
    local command_name

    for command_name in iptables iptables-save iptables-restore ip6tables-save ip6tables-restore; do
        if ! hash "${command_name}" 2>/dev/null; then
            die "required firewall command '${command_name}' is not installed"
        fi
    done

    if systemctl is-active --quiet nftables.service; then
        if ! version="$(iptables --version 2>&1)"; then
            die "can't determine the iptables backend while nftables.service is active"
        fi
        if [[ "${version}" != *"(nf_tables)"* ]]; then
            die "nftables.service is active, but iptables is not using the nftables backend; select iptables-nft"
        fi
    fi
}

save_state() {
    if [[ -f "${state_dir}/active" ]]; then
        die "an archtorify session is already active; run --clearnet first"
    fi

    rm -rf -- "${state_dir}"
    if ! mkdir -m 700 -p "${state_dir}"; then
        die "can't create state directory '${state_dir}'"
    fi

    save_original_file /etc/tor/torrc "${state_dir}/torrc" torrc
    save_original_file /usr/lib/systemd/system/tor.service \
        "${state_dir}/tor.service" tor_service

    if ! iptables-save > "${state_dir}/iptables.v4"; then
        die "can't save current IPv4 firewall rules"
    fi
    if ! ip6tables-save > "${state_dir}/iptables.v6"; then
        die "can't save current IPv6 firewall rules"
    fi
    if ! sysctl -n net.ipv6.conf.all.disable_ipv6 > "${state_dir}/ipv6-all.state"; then
        die "can't save current IPv6 setting"
    fi
    if ! sysctl -n net.ipv6.conf.default.disable_ipv6 > "${state_dir}/ipv6-default.state"; then
        die "can't save current default IPv6 setting"
    fi

    if [[ ! -d /var/lib/tor ]]; then
        die "Tor data directory /var/lib/tor does not exist"
    fi
    if ! find /var/lib/tor -depth -printf '%P\0%U\0%G\0%m\0' \
        > "${state_dir}/tor-data-metadata"; then
        die "can't save Tor data directory permissions"
    fi

    if ! touch "${state_dir}/active"; then
        die "can't mark archtorify session active"
    fi
}

rollback_start() {
    local status=$?
    trap - EXIT
    if [[ -f "${state_dir}/active" ]]; then
        printf "%s\n" "Startup failed; restoring the saved system state" >&2
        if ! restore_state; then
            printf "%s\n" "[ERROR] Automatic rollback failed; run archtorify --clearnet to retry" >&2
        fi
    fi
    exit "${status}"
}

## Configure general settings
#
# - tor package
# - program directories, see: ${data_dir}, ${backup_dir}
# - tor systemd service file: /usr/lib/systemd/system/tor.service
# - tor configuration file: /etc/tor/torrc
# - directory permissions: /var/lib/tor
# - DNS requests are redirected to Tor by the firewall
setup_general() {
    info "Check program settings"

    # tor package
    if ! hash tor 2>/dev/null; then
        die "tor isn't installed, exit"
    fi

    # directories
    if [[ ! -d "${backup_dir}" ]]; then
        die "directory '${backup_dir}' not exist, run makefile first!"
    fi

    if [[ ! -d "${data_dir}" ]]; then
        die "directory '${data_dir}' not exist, run makefile first!"
    fi

    # replace /usr/lib/systemd/system/tor.service
    printf "%s\\n" "Set /usr/lib/systemd/system/tor.service"
    replace_file /usr/lib/systemd/system/tor.service tor.service

    # replace /etc/tor/torrc
    printf "%s\\n" "Set /etc/tor/torrc"
    replace_file /etc/tor/torrc torrc

    # /var/lib/tor permissions
    #
    # required:
    # -rwx------  tor tor
    # (700)
    if [[ "$(stat -c '%U' /var/lib/tor)" != "tor" ]] ||
        [[ "$(stat -c '%a' /var/lib/tor)" != "700" ]]; then

        printf "%s\\n" "Set permissions of /var/lib/tor directory"
        chown -R tor:tor /var/lib/tor
        chmod -R 700 /var/lib/tor
    fi

    # reload systemd daemons for save changes
    printf  "%s\\n" "Reload systemd daemons"
    if ! systemctl --system daemon-reload; then
        die "can't reload systemd daemons"
    fi
}


## iptables settings
#
# This function applies the archtorify firewall rules.
#
# Usage: setup_iptables <arg>
#
# function args:
#       tor_proxy -> set rules for Tor transparent proxy
setup_iptables() {
    case "$1" in
        tor_proxy)
            printf "%s\\n" "Set iptables rules"

            if ! iptables-restore < "${data_dir}/iptables.rules"; then
                die "can't set iptables rules"
            fi
        ;;
    esac
}


## Check public IP address
#
# Make an HTTP request to the ip api service on the list, if the
# first request fails, try with the next, then print the IP address.
#
# Thanks to NotMilitaryAI for this function.
check_ip() {

    # IP API URLs list
    local url_list=(
        'https://ipinfo.io/'
        'https://api.myip.com/'
        'https://ifconfig.me/'
    )

    info "Check public IP Address"

    for url in "${url_list[@]}"; do
        local request="$(curl -s "$url")"
        local response="$?"

        if [[ "$response" -ne 0 ]]; then
            continue
        fi

        printf "%s\\n" "${request}"
        break
    done
}


## Check status of program and services
#
# - tor.service
# - tor settings (check if Tor works correctly)
# - public IP address
check_status() {
    info "Check current status of Tor service"

    if systemctl is-active tor.service >/dev/null 2>&1; then
        msg "Tor service is active"
    else
        die "Tor service is not running! exit"
    fi

    # make HTTP request with curl at: https://check.torproject.org/
    # and grep the necessary strings from the html page to test connection
    # with Tor.
    info "Check Tor network settings"

    # curl SOCKS options:
    #   --socks5 <host[:port]> SOCKS5 proxy on given host + port
    #   --socks5-hostname <host[:port]> SOCKS5 proxy, pass host name to proxy
    local hostport="localhost:9050"
    local url="https://check.torproject.org/"

    if curl --socks5 "${hostport}" --socks5-hostname "${hostport}" -s "${url}" | cat | grep -q 'Congratulations'; then
        msg "Your system is configured to use Tor"
    else
        printf "${red}%s${reset}\\n\\n" "Your system is not using Tor!"
        printf "%s\\n" "try another Tor circuit with '${prog_name} --restart'"
        exit 1
    fi

    check_ip
}


## Start transparent proxy through Tor
start() {
    check_root
    check_firewall_backend

    # Exit if tor.service is already active
    if systemctl is-active tor.service >/dev/null 2>&1 ||
        [[ -f "${state_dir}/active" ]]; then
        die "Tor service is already active, stop it first"
    fi

    banner
    sleep 2
    save_state
    trap rollback_start EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    setup_general

    printf "\\n"
    info "Starting Transparent Proxy"

    # disable IPv6
    printf "%s\\n" "Disable IPv6 with sysctl"
    if ! sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null; then
        die "can't disable IPv6"
    fi
    if ! sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null; then
        die "can't disable default IPv6"
    fi

    # Apply the firewall before Tor starts so non-Tor traffic fails closed.
    setup_iptables tor_proxy

    # start tor.service
    printf "%s\\n" "Start Tor service"
    if ! systemctl start tor.service; then
        die "can't start tor.service, exit!"
    fi

    # check program status
    printf "\\n"
    check_status

    printf "\\n${b}${green}%s${reset} %s\\n" \
            "[OK]" "Transparent Proxy activated, your system is under Tor"
    trap - EXIT INT TERM
}


## Stop transparent proxy
#
# stop connection with Tor Network and return to clearnet navigation
stop() {
    check_root

    if [[ ! -f "${state_dir}/active" ]]; then
        die "no saved archtorify state found; refusing to reset system settings"
    fi

    info "Restoring saved system state"
    if ! restore_state; then
        die "could not fully restore the saved system state; backups were kept for retry"
    fi

    printf "\\n${b}${green}%s${reset} %s\\n" "[-]" "Transparent Proxy stopped"
    exit 0
}


## Restart
#
# restart tor.service (i.e. get new Tor exit node)
# and change public IP address
restart() {
    check_root

    if systemctl is-active tor.service >/dev/null 2>&1; then
        info "Change IP address"

        systemctl restart tor.service iptables
        sleep 1
        check_ip
        exit 0
    else
        die "Tor service is not running! exit"
    fi
}


## Show help menù
usage() {
    printf "%s\\n" "${prog_name} ${version}"
    printf "%s\\n" "Arch Linux - Transparent proxy through Tor"
    printf "%s\\n\\n" "${signature}"

    printf "%s\\n\\n" "Usage: ${prog_name} [option]"

    printf "%s\\n\\n" "Options:"

    printf "%s\\n" "-h, --help      show this help message and exit"
    printf "%s\\n" "-t, --tor       start transparent proxy through tor"
    printf "%s\\n" "-c, --clearnet  reset iptables and return to clearnet navigation"
    printf "%s\\n" "-s, --status    check status of program and services"
    printf "%s\\n" "-i, --ipinfo    show public IP address"
    printf "%s\\n" "-r, --restart   restart tor service and change IP address"
    printf "%s\\n\\n" "-v, --version   display program version and exit"

    printf "%s\\n" "Project URL: ${git_url}"
    printf "%s\\n" "Report bugs: ${git_url}/issues"

    exit 0
}


## Main function
#
# parse command line arguments and start program
main() {
    if [[ "$#" -eq 0 ]]; then
        printf "%s\\n" "${prog_name}: Argument required"
        printf "%s\\n" "Try '${prog_name} --help' for more information."
        exit 1
    fi

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            -t | --tor)
                start
                ;;
            -c | --clearnet)
                stop
                ;;
            -r | --restart)
                restart
                ;;
            -s | --status)
                check_status
                ;;
            -i | --ipinfo)
                check_ip
                ;;
            -v | --version)
                print_version
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            -- | -* | *)
                printf "%s\\n" "${prog_name}: Invalid option '$1'"
                printf "%s\\n" "Try '${prog_name} --help' for more information."
                exit 1
                ;;
        esac
        exit 0
    done
}

# Call main
main "${@}"

