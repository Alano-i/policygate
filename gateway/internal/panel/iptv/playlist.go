// Package iptv provides optional multicast playlist delivery.
package iptv

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

var (
	udp      = regexp.MustCompile("^udp://@233[.]18[.]204[.][0-9]+:5140$")
	group    = regexp.MustCompile("(?i)group-title=\"([^\"]*)\"")
	tvg      = regexp.MustCompile("(?i)tvg-name=\"([^\"]*)\"")
	hd       = regexp.MustCompile("(?i)HD$")
	national = regexp.MustCompile("(?i)^CCTV(?:[-0-9+K ]|$)")
	order    = strings.Fields("CCTV-1 CCTV-2 CCTV-3 CCTV-4 CCTV-5 CCTV-5+ CCTV-6 CCTV-7 CCTV-8 CCTV-9 CCTV-10 CCTV-11 CCTV-12 CCTV-13 CCTV-14 CCTV-15 CCTV-17 CCTV-4K CGTN")
	local    = strings.Fields("都市频道 哈哈炫动 东方影视 新闻综合 五星体育 第一财经 上海教育 东方财经 金色学堂 游戏风云 生活时尚 动漫秀场 乐游 都市剧场 法治天地 多彩文体 快乐垂钓")
	variants = []struct{ after, ip string }{{"北京卫视", "209"}, {"广东卫视", "218"}, {"深圳卫视", "219"}}
)

type channel struct {
	info, link, name string
	rank             int
}

func rename(info, name string) string {
	if n := strings.LastIndexByte(info, ','); n >= 0 {
		return info[:n+1] + name
	}
	return info
}

func transform(raw, msd string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n")
	header := "#EXTM3U"
	if strings.HasPrefix(lines[0], header) {
		header = lines[0]
	}
	base := "http://" + msd + "/udp/"
	var groups [4][]channel
	for i := 1; i+1 < len(lines); i++ {
		info := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(info, "#EXTINF:") {
			continue
		}
		i++
		link := strings.TrimSpace(lines[i])
		if !udp.MatchString(link) {
			continue
		}
		_, name, _ := strings.Cut(info, ",")
		name = strings.TrimSpace(hd.ReplaceAllString(strings.TrimSpace(name), ""))
		title := group.FindStringSubmatch(info)
		bucket, rank := 3, 1000
		switch {
		case national.MatchString(name) || name == "CGTN":
			bucket = 0
			if j := slices.Index(order, name); j >= 0 {
				rank = j
			}
		case len(title) > 1 && strings.TrimSpace(title[1]) == "卫视":
			bucket = 1
		case slices.Contains(local, name):
			bucket = 2
		}
		groups[bucket] = append(groups[bucket], channel{rename(info, name), base + strings.TrimPrefix(link, "udp://@"), name, rank})
	}
	slices.SortStableFunc(groups[0], func(a, b channel) int { return cmp.Or(cmp.Compare(a.rank, b.rank), strings.Compare(a.name, b.name)) })
	out := []string{header}
	seen := map[string]bool{}
	insert := func(info, after, ip string) {
		name := after + "4K HDR"
		if ix := tvg.FindStringSubmatchIndex(info); ix != nil {
			info = info[:ix[2]] + name + info[ix[3]:]
		}
		out = append(out, "", rename(info, name), base+"233.18.204."+ip+":5140")
		seen[after] = true
	}
	for _, items := range groups {
		for _, c := range items {
			out = append(out, "", c.info, c.link)
			for _, v := range variants {
				if c.name == v.after {
					insert(c.info, v.after, v.ip)
				}
			}
		}
	}
	for _, v := range variants {
		if !seen[v.after] {
			insert("#EXTINF:-1 group-title=\"卫视\",", v.after, v.ip)
		}
	}
	return strings.Join(out, "\n") + "\n"
}
