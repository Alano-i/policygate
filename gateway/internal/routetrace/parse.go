package routetrace

import (
	"bytes"
	"encoding/json"
	"math"
	"net/netip"
	"strings"
	"time"
)

type RouteTraceResult struct {
	Target       string   `json:"target"`
	ResolvedIP   string   `json:"resolved_ip"`
	Protocol     string   `json:"protocol"`
	Port         int      `json:"port,omitempty"`
	Reached      bool     `json:"reached"`
	GeoDegraded  bool     `json:"geo_degraded"`
	BackboneTags []string `json:"backbone_tags"`
	Hops         []Hop    `json:"hops"`
}

type Hop struct {
	TTL      int      `json:"ttl"`
	IP       string   `json:"ip,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	RTTMs    float64  `json:"rtt_ms"`
	ASN      string   `json:"asn,omitempty"`
	Country  string   `json:"country,omitempty"`
	Province string   `json:"province,omitempty"`
	City     string   `json:"city,omitempty"`
	ISP      string   `json:"isp,omitempty"`
	Owner    string   `json:"owner,omitempty"`
	Lat      *float64 `json:"lat,omitempty"`
	Lng      *float64 `json:"lng,omitempty"`
}

// v1.7.7 marshals trace.Result directly. The outer index is TTL-1, and
// each inner entry is a sample. time.Duration is encoded in nanoseconds.
type sample struct {
	Success  bool
	Address  struct{ IP string }
	Hostname string
	TTL      int
	RTT      time.Duration
	Geo      struct {
		Asnumber, Country, Prov, City, Isp, Owner, Source string
		Lat                                               *float64 `json:"lat"`
		Lng                                               *float64 `json:"lng"`
	}
}

func validCoords(lat, lng *float64) (float64, float64, bool) {
	if lat == nil || lng == nil {
		return 0, 0, false
	}
	la, lo := *lat, *lng
	if math.IsNaN(la) || math.IsInf(la, 0) || math.IsNaN(lo) || math.IsInf(lo, 0) {
		return 0, 0, false
	}
	if la < -90 || la > 90 || lo < -180 || lo > 180 {
		return 0, 0, false
	}
	if la == 0 && lo == 0 {
		return 0, 0, false
	}
	return la, lo, true
}

var carriers = map[string]string{
	"9929": "联通 9929", "4837": "联通 4837",
	"58807": "移动 CMIN2", "58453": "移动 CMI", "2914": "NTT", "174": "Cogent",
	"3356": "Lumen", "1299": "Arelion",
}

func parse(raw []byte, dest netip.Addr) (RouteTraceResult, bool, error) {
	var data struct {
		Hops       [][]sample
		StopReason struct{ Reason string }
	}
	result := RouteTraceResult{ResolvedIP: dest.String(), BackboneTags: []string{}}
	// Informational lines can precede the single JSON line on stdout.
	raw = bytes.TrimSpace(raw)
	if i := bytes.LastIndex(raw, []byte("\n{\"Hops\"")); i >= 0 {
		raw = raw[i+1:]
	}
	if json.Unmarshal(raw, &data) != nil || len(data.Hops) == 0 || len(data.Hops) > 30 {
		return result, false, ErrProbe
	}
	tags := map[string]bool{}
	telecomIndex := -1
	var hasGeo, hasPublic, cn2, telecom163 bool
	for i, row := range data.Hops {
		hop := Hop{TTL: i + 1}
		var bestIP netip.Addr
		var best time.Duration
		for _, s := range row {
			ip, err := netip.ParseAddr(s.Address.IP)
			if !s.Success || err != nil || s.RTT < 0 {
				continue
			}
			ip = ip.Unmap()
			hasPublic = hasPublic || public(ip)
			g := s.Geo
			// v1.7.7 timeoutGeo fills Country with a localized error message.
			if g.Source == "timeout" || g.Source == "pending" {
				g = sample{}.Geo
			}
			asn := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(g.Asnumber)), "AS")
			lat, lng, hasCoords := validCoords(g.Lat, g.Lng)
			located := g.Country != "" || g.Prov != "" || g.City != "" || g.Isp != "" || g.Owner != ""
			if asn != "" || located || hasCoords {
				hasGeo = true
			}
			tag := carriers[asn]
			cn2 = cn2 || asn == "4809" || strings.HasPrefix(ip.String(), "59.43.")
			telecom163 = telecom163 || asn == "4134" || strings.HasPrefix(ip.String(), "202.97.")
			if (cn2 || telecom163) && telecomIndex < 0 {
				telecomIndex = len(result.BackboneTags)
				result.BackboneTags = append(result.BackboneTags, "电信 163")
			}
			if tag != "" && !tags[tag] {
				tags[tag] = true
				result.BackboneTags = append(result.BackboneTags, tag)
			}
			if ip == dest {
				result.Reached = true
			}
			// Prefer the destination, then the fastest successful reply at this TTL.
			if ip != bestIP {
				if bestIP == dest || (bestIP.IsValid() && ip != dest && s.RTT >= best) {
					continue
				}
				bestIP, best = ip, s.RTT
				hop = Hop{TTL: i + 1, IP: ip.String()}
			}
			// DNS and Geo may finish on a different sample of the same address.
			best = min(best, s.RTT)
			hop.RTTMs = float64(best) / float64(time.Millisecond)
			if s.TTL > 0 {
				hop.TTL = s.TTL
			}
			if s.Hostname != "" {
				hop.Hostname = s.Hostname
			}
			if asn != "" {
				hop.ASN = asn
			}
			if located {
				hop.Country, hop.Province, hop.City = g.Country, g.Prov, g.City
				hop.ISP, hop.Owner = g.Isp, g.Owner
			}
			if hasCoords {
				la, lo := lat, lng
				hop.Lat, hop.Lng = &la, &lo
			}
		}
		result.Hops = append(result.Hops, hop)
	}
	if data.StopReason.Reason != "" {
		result.Reached = data.StopReason.Reason == "destination_reached"
	}
	if cn2 {
		result.BackboneTags[telecomIndex] = "电信 CN2 GIA"
		if telecom163 {
			result.BackboneTags[telecomIndex] = "电信 CN2 GT"
		}
	}
	return result, hasPublic && !hasGeo, nil
}
