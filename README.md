# SubScape

**Passive Subdomain Enumeration Tool**  
**Version 1.0** – by **Alpha Team (Tensor Security Academy)**

![SubScape Banner](https://via.placeholder.com/800x200/000000/00FF41?text=SubScape+-+Passive+Subdomain+Enumeration)  
*(Imagine the big green "SubScape" ASCII art here when you run the tool!)*

SubScape is a fast, beautiful, and completely **passive** subdomain enumeration tool written in Go. It aggressively collects subdomains from **18+ public sources** without requiring any API keys.

Perfect for bug bounty hunters, red teamers, and security researchers who want maximum coverage with minimal noise.

## Features

- **18+ free passive sources** (crt.sh, CertSpotter, HackerTarget, URLScan, Anubis, ThreatMiner, Riddler, Wayback, AlienVault, RapidDNS, ThreatCrowd, BufferOver, Sonar, Subdomain.Center, BeVigil, DNSRepo, Entrust CT, CommonCrawl, and more)
- **No API keys needed** – 100% public data
- Beautiful **colored ASCII banner** and real-time **TUI progress bar**
- Concurrent fetching for speed
- Unique & sorted subdomain output
- Professional CLI options (like Subfinder/Amass)
- Cross-platform (Linux, Windows, macOS)

## Installation

### From Source (Recommended)

```bash
go install github.com/tools-tensorsecurityacademy/SubScape/cmd/subscape@latest
```
