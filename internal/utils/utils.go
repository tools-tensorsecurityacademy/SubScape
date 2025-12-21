package utils

import "strings"

func CleanSubdomain(sub, domain string) string {
	sub = strings.TrimSpace(sub)
	sub = strings.ToLower(sub)
	sub = strings.TrimPrefix(sub, "*.")
	sub = strings.TrimSuffix(sub, ".")

	if sub == "" || sub == domain {
		return ""
	}
	if !strings.HasSuffix(sub, "."+domain) {
		return ""
	}
	return sub
}

func MapToSlice(m map[string]struct{}) []string {
	list := make([]string, 0, len(m))
	for k := range m {
		list = append(list, k)
	}
	return list
}
