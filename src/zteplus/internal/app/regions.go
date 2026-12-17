package app

import (
	"slices"
	"strings"

	"zteplus/internal/config"
	"zteplus/internal/core"
)

var regionWords = map[string]string{
	"香港": "HK", "港岛": "HK", "深港": "HK", "沪港": "HK", "廣港": "HK", "HONG KONG": "HK",
	"台湾": "TW", "臺灣": "TW", "台北": "TW", "臺北": "TW", "澳门": "MO", "澳門": "MO",
	"日本": "JP", "东京": "JP", "東京": "JP", "大阪": "JP", "沪日": "JP", "深日": "JP",
	"新加坡": "SG", "狮城": "SG", "新国": "SG", "韩国": "KR", "韓國": "KR", "首尔": "KR",
	"美国": "US", "美國": "US", "洛杉矶": "US", "西雅图": "US", "纽约": "US", "美西": "US", "美东": "US",
	"LOS ANGELES": "US", "NEW YORK": "US", "UNITED STATES": "US", "SAN JOSE": "US",
	"加拿大": "CA", "英国": "GB", "伦敦": "GB", "德国": "DE", "法兰克福": "DE", "法国": "FR", "巴黎": "FR",
	"澳大利亚": "AU", "澳洲": "AU", "悉尼": "AU", "新西兰": "NZ", "俄罗斯": "RU", "荷兰": "NL", "瑞士": "CH",
	"越南": "VN", "泰国": "TH", "马来西亚": "MY", "印度尼西亚": "ID", "印尼": "ID", "菲律宾": "PH",
	"土耳其": "TR", "巴西": "BR", "阿根廷": "AR", "阿联酋": "AE", "迪拜": "AE", "南非": "ZA", "中国大陆": "CN",
}

var regionTokens = func() map[string]string {
	aliases := map[string]string{
		"HK": "HKG HONGKONG", "TW": "TWN TAIWAN TPE TAIPEI", "MO": "MACAU MACAO", "JP": "JPN JAPAN TOKYO OSAKA NRT HND KIX",
		"SG": "SGP SINGAPORE SIN", "KR": "KOR KOREA SEOUL ICN", "US": "USA LAX SEA SJC SFO SEATTLE NYC",
		"CA": "CANADA TORONTO VANCOUVER", "GB": "UK GBR LONDON LHR", "DE": "GERMANY FRANKFURT FRA", "FR": "FRANCE PARIS",
		"AU": "AUSTRALIA SYDNEY SYD", "NZ": "AUCKLAND", "RU": "RUSSIA MOSCOW", "NL": "NETHERLANDS AMSTERDAM AMS", "CH": "SWITZERLAND",
		"VN": "VIETNAM", "TH": "THAILAND BANGKOK", "MY": "MALAYSIA", "ID": "INDONESIA", "PH": "PHILIPPINES", "IN": "INDIA",
		"TR": "TURKEY", "BR": "BRAZIL", "AR": "ARGENTINA", "AE": "DUBAI", "ZA": "", "CN": "CHINA", "IT": "ITALY", "ES": "SPAIN",
	}
	result := make(map[string]string)
	for code, words := range aliases {
		result[code] = code
		for word := range strings.FieldsSeq(words) {
			result[word] = code
		}
	}
	return result
}()

// Labels describe the advertised exit, not a geolocation measurement.
func nodeRegion(name string) string {
	_, name = core.SplitNode(name)
	for _, arrow := range []string{"→", "->", "⇒", "➜", "=>"} {
		if pos := strings.LastIndex(name, arrow); pos >= 0 {
			name = name[pos+len(arrow):]
		}
	}
	name = strings.ToUpper(name)
	region := ""
	match := func(code string) bool {
		if code == "" {
			return true
		}
		if region != "" && region != code {
			return false
		}
		region = code
		return true
	}
	var flag rune
	for _, r := range name {
		if r < '🇦' || r > '🇿' {
			flag = 0
			continue
		}
		if flag == 0 {
			flag = r
			continue
		}
		if !match(string([]rune{flag - '🇦' + 'A', r - '🇦' + 'A'})) {
			return ""
		}
		flag = 0
	}
	for token := range strings.FieldsFuncSeq(name, func(r rune) bool { return r < 'A' || r > 'Z' }) {
		if !match(regionTokens[token]) {
			return ""
		}
	}
	for word, code := range regionWords {
		if strings.Contains(name, word) && !match(code) {
			return ""
		}
	}
	if strings.Contains(name, "印度") && !strings.Contains(name, "印度尼西亚") && !match("IN") {
		return ""
	}
	return region
}

const dailySources = len(core.Sources) - 1
const finalTier = 4 * dailySources

func effectiveRegion(name string, policy config.OutletPolicy) string {
	if region := policy.Nodes[name].Region; region != "" {
		return region
	}
	return nodeRegion(name)
}

func sourceRank(index int, p config.OutletPolicy) int {
	score := func(i int) int {
		s := p.Sources[i]
		rank := s.Priority
		if rank == 0 {
			rank = i + 1
		}
		if s.Usage == "backup" {
			rank += dailySources
		}
		return rank*dailySources + i
	}
	rank := 0
	for i := range dailySources {
		if score(i) < score(index) {
			rank++
		}
	}
	return rank
}

func tier(name string, regions []string, policy config.OutletPolicy) int {
	if strings.HasPrefix(name, "ZTEPLUS-") || name == "" || name == "DIRECT" || name == "REJECT" || subscriptionNotice(name) {
		return -1
	}
	source, _ := core.SplitNode(name)
	if policy.Nodes[name].Disabled || policy.Sources[source].Usage == "manual" {
		return -1
	}
	if source == dailySources {
		return finalTier
	}
	source = sourceRank(source, policy)
	if len(regions) == 0 {
		return source
	}
	index := slices.Index(regions, effectiveRegion(name, policy))
	if index < 0 {
		if policy.Strict {
			return -1
		}
		index = len(regions)
	}
	return index*dailySources + source
}

func eligible(name string, policy config.OutletPolicy) bool {
	return tier(name, strings.Fields(policy.Regions), policy) >= 0
}
