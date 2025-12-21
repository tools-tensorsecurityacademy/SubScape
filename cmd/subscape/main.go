package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/progress"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/common-nighthawk/go-figure"
	"github.com/muesli/termenv"
	"github.com/tools-tensorsecurityacademy/SubScape/internal/sources"
	"github.com/tools-tensorsecurityacademy/SubScape/internal/utils"
)

const version = "1.0"

var (
	titleStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FF41")).Bold(true)
	bannerStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FFFF")).Bold(true)
	successStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FF00")).Bold(true)

	domain      string
	outputFile  string
	noColor     bool
	verbose     bool
	silent      bool
	listSources bool
	stats       bool
	showVersion bool
	helpFlag    bool // for -h / --help
)

func printBanner() {
	if silent {
		return
	}

	if noColor {
		fmt.Printf("SubScape v%s - by Team Alpha (Tensor Security Academy)\n", version)
		fmt.Println("Passive Subdomain Enumeration - 18+ Sources - No API Keys")
		fmt.Println()
		return
	}

	figure.NewColorFigure("SubScape", "doom", "green", true).Print()
	fmt.Println(titleStyle.Render("Version " + version))
	fmt.Println(bannerStyle.Render("by Team Alpha (Tensor Security Academy)"))
	fmt.Println(bannerStyle.Render("Passive Subdomain Enumeration - 18+ Sources - No API Keys"))
	fmt.Println()
}

func printHelp() {
	printBanner()
	fmt.Println("Usage:")
	fmt.Println("  subscape -d <domain> [options]")
	fmt.Println()
	fmt.Println("Required:")
	fmt.Println("  -d string")
	fmt.Println("        Target domain to enumerate (e.g., example.com)")
	fmt.Println()
	fmt.Println("Optional:")
	fmt.Println("  -o string")
	fmt.Println("        Output file to save subdomains")
	fmt.Println("  -silent")
	fmt.Println("        Silent mode: only output subdomains (no banner/TUI)")
	fmt.Println("  -v    Verbose output (show source progress in silent mode)")
	fmt.Println("  -nc, -no-color")
	fmt.Println("        Disable colored output")
	fmt.Println("  -ls, -list-sources")
	fmt.Println("        List all available sources and exit")
	fmt.Println("  -stats")
	fmt.Println("        Show per-source statistics after enumeration")
	fmt.Println("  -version")
	fmt.Println("        Show tool version and exit")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  subscape -d tesla.com")
	fmt.Println("  subscape -d tesla.com -o tesla_subs.txt -stats")
	fmt.Println("  subscape -d tesla.com -silent -o subs.txt")
	fmt.Println("  subscape -ls")
	fmt.Println("  subscape -version")
	fmt.Println()
}

func listAllSources() {
	fmt.Println("Available Sources:")
	for i, src := range sources.SourceList {
		fmt.Printf(" %2d. %s [+]\n", i+1, src.Name)
	}
	fmt.Printf("\nTotal: %d sources\n", len(sources.SourceList))
}

type model struct {
	domain    string
	progress  progress.Model
	completed int
	total     int
	done      bool
}

func initialModel(domain string) model {
	prog := progress.New(
		progress.WithGradient("#00FF00", "#00AAAA"),
		progress.WithWidth(50),
		progress.WithoutPercentage(),
	)
	return model{
		domain:   domain,
		progress: prog,
		total:    len(sources.SourceList),
	}
}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "q" || msg.String() == "ctrl+c" || msg.String() == "esc" {
			os.Exit(0)
		}
	case tea.WindowSizeMsg:
		m.progress.Width = msg.Width - 20
		if m.progress.Width > 80 {
			m.progress.Width = 80
		}
	case sources.ProgressMsg:
		m.completed = msg.Completed
		if m.completed >= m.total {
			m.done = true
			return m, tea.Quit
		}
		return m, m.progress.SetPercent(float64(m.completed) / float64(m.total))
	}
	return m, nil
}

func (m model) View() string {
	if m.done || silent {
		return ""
	}
	s := fmt.Sprintf("Target: %s\n\n", titleStyle.Render(m.domain))
	s += fmt.Sprintf("Sources Completed: %d / %d\n", m.completed, m.total)
	s += m.progress.View() + "\n\n"
	s += "Press q or Ctrl+C to quit\n"
	return s
}

func saveToFile(subs []string, filename string) error {
	data := strings.Join(subs, "\n") + "\n"
	return os.WriteFile(filename, []byte(data), 0644)
}

func printStats() {
	statsMap := make(map[string]int)
	sources.GetSourceStats(&statsMap)

	fmt.Println("\nSource Statistics:")
	fmt.Printf("%-20s %-12s\n", "Source", "New Unique")
	fmt.Println(strings.Repeat("-", 35))
	for _, src := range sources.SourceList {
		count := statsMap[src.Name]
		mark := "[+]"
		if count == 0 {
			mark = "[-]"
		}
		fmt.Printf("%-20s %s %d\n", src.Name, mark, count)
	}
}

func main() {
	// Define flags
	flag.StringVar(&domain, "d", "", "Target domain (required)")
	flag.StringVar(&outputFile, "o", "", "Output file to save subdomains")
	flag.BoolVar(&silent, "silent", false, "Silent mode: only output subdomains")
	flag.BoolVar(&verbose, "v", false, "Verbose output")
	flag.BoolVar(&noColor, "nc", false, "Disable color output")
	flag.BoolVar(&noColor, "no-color", false, "Disable color output")
	flag.BoolVar(&listSources, "ls", false, "List all available sources")
	flag.BoolVar(&listSources, "list-sources", false, "List all available sources")
	flag.BoolVar(&stats, "stats", false, "Show per-source statistics")
	flag.BoolVar(&showVersion, "version", false, "Show version and exit")
	flag.BoolVar(&helpFlag, "h", false, "Show help and usage")

	// Override default help to show our custom one
	flag.Usage = printHelp

	flag.Parse()

	if showVersion {
		fmt.Printf("SubScape v%s\n", version)
		os.Exit(0)
	}

	if helpFlag {
		printHelp()
		os.Exit(0)
	}

	if noColor {
		lipgloss.SetColorProfile(termenv.Ascii)
	}

	if listSources {
		listAllSources()
		os.Exit(0)
	}

	if domain == "" {
		printHelp()
		os.Exit(1)
	}

	printBanner()

	if silent {
		sources.RunSilent(domain, verbose)
	} else {
		p := tea.NewProgram(initialModel(domain), tea.WithAltScreen())
		go sources.RunWithProgress(domain, p)
		if _, err := p.Run(); err != nil {
			log.Fatalf("TUI error: %v", err)
		}
	}

	finalSubs := sources.GetSubdomains()
	subList := utils.MapToSlice(finalSubs)
	sort.Strings(subList)

	if outputFile != "" {
		if err := saveToFile(subList, outputFile); err != nil {
			log.Printf("Failed to save to %s: %v", outputFile, err)
		} else if !silent {
			fmt.Printf("Saved %d subdomains to %s\n", len(subList), outputFile)
		}
	}

	if silent {
		for _, sub := range subList {
			fmt.Println(sub)
		}
		return
	}

	fmt.Printf("\n[SUCCESS] Enumeration Complete!\n\n")
	fmt.Printf("=> Found %d unique subdomains for %s\n\n", len(subList), domain)

	for _, sub := range subList {
		fmt.Println(sub)
	}

	if stats {
		printStats()
	}

	fmt.Println("\nHappy Hunting!")
}
