# SubScape

**Passive Subdomain Enumeration Tool**  
**Version 1.0** – by **Alpha Team (Tensor Security Academy)**

```
 _____         _      _____
/  ___|       | |    /  ___|
\ `--.  _   _ | |__  \ `--.   ___   __ _  _ __    ___
 `--. \| | | || '_ \  `--. \ / __| / _` || '_ \  / _ \
/\__/ /| |_| || |_) |/\__/ /| (__ | (_| || |_) ||  __/
\____/  \__,_||_.__/ \____/  \___| \__,_|| .__/  \___|
                                         | |
                                         |_|
Version 1.0
by Team Alpha (Tensor Security Academy)
Passive Subdomain Enumeration - 18+ Sources - No API Keys
```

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

### Or build manually
```
git clone https://github.com/tools-tensorsecurityacademy/SubScape.git
cd SubScape
go build -trimpath -ldflags="-s -w" -o subscape cmd/subscape/main.go
sudo mv subscape /usr/local/bin/  # optional: make it available globally
```

### Usage
```
subscape -d example.com
```

### Flags

| Flag                        | Description                                                                 |
|-----------------------------|-----------------------------------------------------------------------------|
| `-d <domain>`               | Target domain (required)                                                     |
| `-o <file>`                 | Save subdomains to file                                                     |
| `-silent`                   | Only output subdomains (great for piping)                                   |
| `-v`                        | Verbose output (shows source progress in silent mode)                       |
| `-nc`, `-no-color`          | Disable colored output                                                      |
| `-ls`, `-list-sources`      | List all available sources and exit                                         |
| `-stats`                    | Show how many new unique subdomains each source contributed                 |
| `-version`                  | Show version and exit                                                       |
| `-h`                        | Show help with banner                                                       |

### Examples
```
# Normal run with banner and TUI progress
subscape -d tesla.com

# Save results to a file
subscape -d tesla.com -o tesla_subs.txt

# Pipe-friendly mode
subscape -d tesla.com -silent > subs.txt

# See which sources found the most new subdomains
subscape -d tesla.com -stats

# Verbose + silent (useful in scripts)
subscape -d tesla.com -silent -v

# List all sources
subscape -ls

# No colors (for clean logs)
subscape -d tesla.com -nc

# Show help (with full banner)
subscape -h
```

***License***
MIT License – free to use, modify, and distribute.

***Happy Hunting! 🏴‍☠️***
Made with passion by Alpha Team @ Tensor Security Academy

