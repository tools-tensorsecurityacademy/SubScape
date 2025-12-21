package sources

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/tools-tensorsecurityacademy/SubScape/internal/utils"
)

type Source struct {
	Name        string
	URLTemplate string
	ParseFunc   func([]byte, string) ([]string, error)
}

type ProgressMsg struct {
	Completed int
	Total     int
}

// Thread-safe storage for subdomains and per-source stats
var (
	collectedSubs sync.Map // map[string]struct{}
	sourceStats   sync.Map // map[string]int - unique subdomains contributed by each source
	SourceList    = []Source{
		{"crt.sh", "https://crt.sh/?q=%25.{domain}&output=json", parseCrtSh},
		{"certspotter", "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names", parseCertSpotter},
		{"hackertarget", "https://api.hackertarget.com/hostsearch/?q={domain}", parseHackerTarget},
		{"urlscan", "https://urlscan.io/api/v1/search/?q=domain:{domain}", parseUrlScan},
		{"anubis", "https://jldc.me/anubis/subdomains/{domain}", parseAnubis},
		{"threatminer", "https://api.threatminer.org/v2/domain.php?q={domain}&rt=5", parseThreatMiner},
		{"riddler", "https://riddler.io/search/exportcsv?q=pld:{domain}", parseRiddler},
		{"wayback", "https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&fl=original", parseWayback},
		{"alienvault", "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", parseAlienVault},
		{"rapiddns", "https://rapiddns.io/subdomain/{domain}?full=1&down=1", parseRapidDNS},
		{"threatcrowd", "https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}", parseThreatCrowd},
		{"bufferover", "https://dns.bufferover.run/dns?q=.{domain}", parseBufferOver},
		{"sonar", "https://sonar.omnisint.io/subdomains/{domain}", parseSonar},
		{"subdomaincenter", "https://api.subdomain.center/?domain={domain}", parseSubdomainCenter},
		{"bevigil", "https://osint.bevigil.com/api/{domain}/subdomains/", parseBevigil},
		{"dnsrepo", "https://dnsrepo.noc.org/api/?search={domain}", parseDnsRepo},
		{"entrustct", "https://ctsearch.entrust.com/api/v1/certificates?fields=subjectDN&domain={domain}&includeExpired=true&limit=5000", parseEntrustCT},
		{"commoncrawl", "http://index.commoncrawl.org/CC-MAIN-2024-51-index?url=*.{domain}/*&output=json", parseCommonCrawl},
	}
)

// ======================== PARSE FUNCTIONS ========================

func parseCrtSh(body []byte, domain string) ([]string, error) {
	var results []map[string]interface{}
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	for _, r := range results {
		if name, ok := r["name_value"].(string); ok {
			for _, line := range strings.Split(name, "\n") {
				if cleaned := utils.CleanSubdomain(line, domain); cleaned != "" {
					subs[cleaned] = true
				}
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseCertSpotter(body []byte, domain string) ([]string, error) {
	var results []map[string]interface{}
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	for _, cert := range results {
		if dnsNames, ok := cert["dns_names"].([]interface{}); ok {
			for _, name := range dnsNames {
				if s, ok := name.(string); ok {
					if cleaned := utils.CleanSubdomain(s, domain); cleaned != "" {
						subs[cleaned] = true
					}
				}
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseHackerTarget(body []byte, domain string) ([]string, error) {
	subs := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		if len(parts) > 0 {
			if cleaned := utils.CleanSubdomain(parts[0], domain); cleaned != "" {
				subs[cleaned] = true
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseUrlScan(body []byte, domain string) ([]string, error) {
	var result struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	for _, r := range result.Results {
		if cleaned := utils.CleanSubdomain(r.Page.Domain, domain); cleaned != "" {
			subs[cleaned] = true
		}
	}
	return mapToSlice(subs), nil
}

func parseAnubis(body []byte, domain string) ([]string, error) {
	var subs []string
	if err := json.Unmarshal(body, &subs); err != nil {
		return nil, err
	}
	res := make(map[string]bool)
	for _, s := range subs {
		if cleaned := utils.CleanSubdomain(s, domain); cleaned != "" {
			res[cleaned] = true
		}
	}
	return mapToSlice(res), nil
}

func parseThreatMiner(body []byte, domain string) ([]string, error) {
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	subsI, _ := result["results"].([]interface{})
	res := make(map[string]bool)
	for _, s := range subsI {
		if str, ok := s.(string); ok {
			if cleaned := utils.CleanSubdomain(str, domain); cleaned != "" {
				res[cleaned] = true
			}
		}
	}
	return mapToSlice(res), nil
}

func parseRiddler(body []byte, domain string) ([]string, error) {
	reader := csv.NewReader(bytes.NewReader(body))
	records, _ := reader.ReadAll()
	subs := make(map[string]bool)
	for i, row := range records {
		if i == 0 {
			continue
		}
		if len(row) > 3 {
			if cleaned := utils.CleanSubdomain(row[3], domain); cleaned != "" {
				subs[cleaned] = true
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseWayback(body []byte, domain string) ([]string, error) {
	var urls [][]string
	if err := json.Unmarshal(body, &urls); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	for i, u := range urls {
		if i == 0 || len(u) == 0 {
			continue
		}
		parsed, err := url.Parse(u[0])
		if err != nil {
			continue
		}
		if cleaned := utils.CleanSubdomain(parsed.Hostname(), domain); cleaned != "" {
			subs[cleaned] = true
		}
	}
	return mapToSlice(subs), nil
}

func parseAlienVault(body []byte, domain string) ([]string, error) {
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	pdnsI, _ := result["passive_dns"].([]interface{})
	subs := make(map[string]bool)
	for _, entry := range pdnsI {
		if m, ok := entry.(map[string]interface{}); ok {
			if host, ok := m["hostname"].(string); ok {
				if cleaned := utils.CleanSubdomain(host, domain); cleaned != "" {
					subs[cleaned] = true
				}
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseRapidDNS(body []byte, domain string) ([]string, error) {
	subs := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "<td>") {
			parts := strings.Split(line, "<td>")
			for _, p := range parts[1:] {
				if end := strings.Index(p, "</td>"); end != -1 {
					clean := strings.TrimSpace(p[:end])
					if cleaned := utils.CleanSubdomain(clean, domain); cleaned != "" {
						subs[cleaned] = true
					}
				}
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseThreatCrowd(body []byte, domain string) ([]string, error) {
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	subsI, _ := result["subdomains"].([]interface{})
	res := make(map[string]bool)
	for _, s := range subsI {
		if str, ok := s.(string); ok {
			if cleaned := utils.CleanSubdomain(str, domain); cleaned != "" {
				res[cleaned] = true
			}
		}
	}
	return mapToSlice(res), nil
}

func parseBufferOver(body []byte, domain string) ([]string, error) {
	var result struct {
		FDNS_A []string `json:"FDNS_A"`
		RDNS   []string `json:"RDNS"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	for _, entry := range result.FDNS_A {
		if parts := strings.Split(entry, ","); len(parts) > 1 {
			if cleaned := utils.CleanSubdomain(parts[1], domain); cleaned != "" {
				subs[cleaned] = true
			}
		}
	}
	for _, entry := range result.RDNS {
		if parts := strings.Split(entry, ","); len(parts) > 1 {
			if cleaned := utils.CleanSubdomain(parts[1], domain); cleaned != "" {
				subs[cleaned] = true
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseSonar(body []byte, domain string) ([]string, error) {
	var subs []string
	if err := json.Unmarshal(body, &subs); err != nil {
		return nil, err
	}
	res := make(map[string]bool)
	for _, s := range subs {
		if cleaned := utils.CleanSubdomain(s, domain); cleaned != "" {
			res[cleaned] = true
		}
	}
	return mapToSlice(res), nil
}

func parseSubdomainCenter(body []byte, domain string) ([]string, error) {
	var subs []string
	if err := json.Unmarshal(body, &subs); err != nil {
		return nil, err
	}
	res := make(map[string]bool)
	for _, s := range subs {
		if cleaned := utils.CleanSubdomain(s, domain); cleaned != "" {
			res[cleaned] = true
		}
	}
	return mapToSlice(res), nil
}

func parseBevigil(body []byte, domain string) ([]string, error) {
	var result map[string][]string
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	subsList, ok := result["subdomains"]
	if !ok {
		return nil, nil
	}
	res := make(map[string]bool)
	for _, s := range subsList {
		if cleaned := utils.CleanSubdomain(s, domain); cleaned != "" {
			res[cleaned] = true
		}
	}
	return mapToSlice(res), nil
}

func parseDnsRepo(body []byte, domain string) ([]string, error) {
	var subs []string
	if err := json.Unmarshal(body, &subs); err != nil {
		return nil, err
	}
	res := make(map[string]bool)
	for _, s := range subs {
		if cleaned := utils.CleanSubdomain(s, domain); cleaned != "" {
			res[cleaned] = true
		}
	}
	return mapToSlice(res), nil
}

func parseEntrustCT(body []byte, domain string) ([]string, error) {
	var results []map[string]interface{}
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	re := regexp.MustCompile(`[a-zA-Z0-9-]+\.` + regexp.QuoteMeta(domain))
	for _, r := range results {
		if dn, ok := r["subjectDN"].(string); ok {
			matches := re.FindAllString(dn, -1)
			for _, m := range matches {
				if cleaned := utils.CleanSubdomain(m, domain); cleaned != "" {
					subs[cleaned] = true
				}
			}
		}
	}
	return mapToSlice(subs), nil
}

func parseCommonCrawl(body []byte, domain string) ([]string, error) {
	var lines [][]string
	if err := json.Unmarshal(body, &lines); err != nil {
		return nil, err
	}
	subs := make(map[string]bool)
	for i, line := range lines {
		if i == 0 || len(line) < 1 {
			continue
		}
		u, err := url.Parse(line[0])
		if err != nil {
			continue
		}
		host := u.Hostname()
		if cleaned := utils.CleanSubdomain(host, domain); cleaned != "" {
			subs[cleaned] = true
		}
	}
	return mapToSlice(subs), nil
}

func mapToSlice(m map[string]bool) []string {
	list := make([]string, 0, len(m))
	for k := range m {
		list = append(list, k)
	}
	return list
}

// ======================== ENUMERATION FUNCTIONS ========================

func RunWithProgress(domain string, prog *tea.Program) {
	client := &http.Client{Timeout: 30 * time.Second}
	total := len(SourceList)

	for i, src := range SourceList {
		go func(s Source, idx int) {
			urlStr := strings.ReplaceAll(s.URLTemplate, "{domain}", domain)

			req, _ := http.NewRequest("GET", urlStr, nil)
			req.Header.Set("User-Agent", "SubScape/1.0 (+https://github.com/tools-tensorsecurityacademy/SubScape)")

			resp, err := client.Do(req)
			if err != nil || resp.StatusCode != 200 {
				prog.Send(ProgressMsg{Completed: idx + 1, Total: total})
				return
			}
			defer resp.Body.Close()

			body, _ := io.ReadAll(resp.Body)
			subs, _ := s.ParseFunc(body, domain)

			countNew := 0
			for _, sub := range subs {
				if _, loaded := collectedSubs.LoadOrStore(sub, struct{}{}); !loaded {
					countNew++
				}
			}

			// Update stats: add new unique contributions
			if val, ok := sourceStats.Load(s.Name); ok {
				sourceStats.Store(s.Name, val.(int)+countNew)
			} else {
				sourceStats.Store(s.Name, countNew)
			}

			prog.Send(ProgressMsg{Completed: idx + 1, Total: total})
		}(src, i)

		time.Sleep(200 * time.Millisecond)
	}
}

func RunSilent(domain string, verbose bool) {
	client := &http.Client{Timeout: 30 * time.Second}

	for _, src := range SourceList {
		if verbose {
			fmt.Printf("[*] Querying %s...\n", src.Name)
		}

		urlStr := strings.ReplaceAll(src.URLTemplate, "{domain}", domain)
		req, _ := http.NewRequest("GET", urlStr, nil)
		req.Header.Set("User-Agent", "SubScape/1.0")

		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != 200 {
			if verbose {
				fmt.Printf("[-] %s: failed or rate-limited\n", src.Name)
			}
			continue
		}
		defer resp.Body.Close()

		body, _ := io.ReadAll(resp.Body)
		subs, _ := src.ParseFunc(body, domain)

		countNew := 0
		for _, sub := range subs {
			if _, loaded := collectedSubs.LoadOrStore(sub, struct{}{}); !loaded {
				countNew++
			}
		}

		if val, ok := sourceStats.Load(src.Name); ok {
			sourceStats.Store(src.Name, val.(int)+countNew)
		} else {
			sourceStats.Store(src.Name, countNew)
		}

		if verbose {
			fmt.Printf("[+] %s → %d new subdomains\n", src.Name, countNew)
		}
	}
}

func GetSubdomains() map[string]struct{} {
	subs := make(map[string]struct{})
	collectedSubs.Range(func(key, value any) bool {
		subs[key.(string)] = struct{}{}
		return true
	})
	return subs
}

func GetSourceStats(m *map[string]int) {
	sourceStats.Range(func(key, value any) bool {
		(*m)[key.(string)] = value.(int)
		return true
	})
}
