<p align="center">
<img src="img/logo.png" alt="archtorify">
</p>

<p align="center">
Transparent Proxy through Tor for Arch Linux
</p>

<p align="center">
<a href="https://github.com/brainfucksec/archtorify/commits/master"><img src="https://img.shields.io/badge/version-1.30.1-blue"></a>
<a href="https://github.com/brainfucksec/archtorify/wiki"><img src="https://img.shields.io/badge/docs-passing-brightgreen.svg"></a>
<a href="https://github.com/brainfucksec/archtorify/blob/master/LICENSE"><img src="https://img.shields.io/github/license/brainfucksec/archtorify.svg"></a>
<a href="https://github.com/brainfucksec/archtorify/network/members"><img src="https://img.shields.io/github/forks/brainfucksec/archtorify.svg"></a>
</p>

## About archtorify

**archtorify** is a shell script for [Arch Linux](https://www.archlinux.org/) which use [iptables](https://www.netfilter.org/projects/iptables/index.html) settings to create a **Transparent Proxy through the Tor Network**, the program also allows you to perform various checks like checking the Tor Exit Node (i.e. your public IP address when you are under Tor proxy) or if Tor has been configured correctly checking service and network settings.

In simple terms, with archtorify you can redirect all traffic of your Arch Linux operating system through the Tor Network.

Archtorify saves and restores the rules managed by the selected `iptables` frontend directly with `iptables-save`/`iptables-restore`; it does not require `nft` or start `iptables.service`, so legacy iptables systems continue to work. On nftables-based systems, use the `iptables-nft` compatibility frontend. If `nftables.service` is active, `iptables --version` must report `(nf_tables)`. Clearnet restores the saved iptables rules and clears only archtorify-created compatibility tables that were absent from the snapshot; it does not flush native nftables tables. Do not uninstall while an archtorify session is active, because uninstalling would remove the saved recovery state. DNS is redirected through Tor by firewall rules; archtorify leaves `/etc/resolv.conf` and systemd-resolved configuration untouched.

See: [ArchWiki: Tor - Transparent Torification](https://wiki.archlinux.org/title/Tor#Transparent_Torification)

## Getting started

[To know how to install and use archtorify see the Wiki](https://github.com/brainfucksec/archtorify/wiki)

## Credits

* The realization of this program was possible only with:

    * The [Tor Project documentation](https://gitlab.torproject.org/tpo/tpa/team/-/wikis/home)

    * The users of [Arch Linux Community](https://bbs.archlinux.org/) that helped me in the building of the AUR package

    * The [Whonix](https://www.whonix.org/) Team and their [documentation](https://www.whonix.org/wiki/Documentation)

    * All users of who with their reports help to improve this project

* "Tor" is a trademark of The Tor Project, Inc.. Please see: https://www.torproject.org

---

## Donations

Please donate a little to support my projects:

**Bitcoin**

![.](img/bitcoin.png)

```
19vqscjZcpa22qScPoQEuHJyyiyKokZ6C3
```

**Monero**

![.](img/monero.png)

```
42HrxGUKPzNNJKFguPfFhXQajwNDnhLbogy6EWexWw9Sh5pTumVk7dkcD2PB4MuFgD1m8rnaR3pr1g852BWUTpXaTo9rQyr
```
