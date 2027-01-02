package nodeparser

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

var unsafeID = regexp.MustCompile("[^a-zA-Z0-9_-]")
var slugSeparator = regexp.MustCompile("[^a-zA-Z0-9一-鿿_-]+")

// SubscriptionSlug is shared by the subscription view and traffic tags.
func SubscriptionSlug(name, id string) string {
	slug := []rune(strings.Trim(slugSeparator.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-"))
	if len(slug) == 0 {
		fallback := []rune(api.Or(id, "sub"))
		return string(fallback[:min(16, len(fallback))])
	}
	return string(slug[:min(32, len(slug))])
}

func Cache(id string) string {
	return "subscriptions_cache/" + unsafeID.ReplaceAllString(id, "") + ".json"
}

func ReadList(root, file, key string) ([]api.M, error) {
	var doc any
	if e := store.ReadJSON(root, file, &doc); e != nil {
		return nil, e
	}
	if m := api.Obj(doc); m != nil {
		doc = m[key]
	}
	if api.Arr(doc) == nil {
		return nil, fmt.Errorf("invalid %s list", key)
	}
	out := []api.M{}
	for _, v := range api.Arr(doc) {
		if m := api.Obj(v); m != nil {
			out = append(out, m)
		}
	}
	return out, nil
}

func manual(s *api.State) ([]api.M, error) {
	a, upgrade, e := readManual(s)
	if upgrade {
		e = save(s, a)
	}
	return a, e
}

func readManual(s *api.State) ([]api.M, bool, error) {
	a, e := ReadList(s.SecretsDir, "nodes.json", "nodes")
	if e != nil {
		return nil, false, e
	}
	upgrade := false
	for i, n := range a {
		if n["outbound"] == nil && n["type"] != nil {
			a[i] = record(n, api.M{})
			upgrade = true
		}
	}
	return a, upgrade, nil
}

func save(s *api.State, a []api.M) error {
	return store.WriteJSON(filepath.Join(s.SecretsDir, "nodes.json"), api.M{"nodes": a})
}

func record(o, m api.M) api.M {
	return api.M{
		"id":       api.ID(),
		"outbound": o,
		"enabled":  m["enabled"] != false,
		"tier":     api.Or(api.S(m, "tier"), "standard"),
		"tags":     api.Unique(api.Strings(m["tags"])),
		"note":     api.S(m, "note"),
	}
}

func All(s *api.State) []api.M { a, _ := Snapshot(s); return a }

// Records keeps metadata for historical traffic, including disabled manual
// nodes. A damaged subscription cache doesn't invalidate unrelated labels.
func Records(s *api.State) []api.M {
	s.Nodes.Lock()
	defer s.Nodes.Unlock()
	a, _ := manual(s)
	records, _, _ := mergeRecords(s, a)
	return records
}

// Snapshot fails closed on damaged secret files. Never publish an incomplete
// set of nodes just because a JSON document could not be decoded.
func Snapshot(s *api.State) ([]api.M, error) {
	inventory, err := SnapshotWithSources(s)
	return inventory.Nodes, err
}

// Inventory keeps provenance outside the outbounds, so the renderer and
// fingerprints see exactly the same fields as before.
type Inventory struct {
	Nodes      []api.M
	Subscribed map[string]bool
}

// SnapshotReadOnly normalizes legacy nodes without persisting the migration.
func SnapshotReadOnly(s *api.State) (Inventory, error) {
	s.Nodes.RLock()
	defer s.Nodes.RUnlock()
	a, _, err := readManual(s)
	if err != nil {
		return Inventory{}, err
	}
	return merge(s, a)
}

func SnapshotWithSources(s *api.State) (Inventory, error) {
	s.Nodes.Lock()
	defer s.Nodes.Unlock()
	a, e := manual(s)
	if e != nil {
		return Inventory{}, e
	}
	return merge(s, a)
}

func merge(s *api.State, a []api.M) (Inventory, error) {
	records, subscribed, err := mergeRecords(s, a)
	if err != nil {
		return Inventory{}, err
	}
	out := Inventory{Nodes: make([]api.M, 0, len(records)), Subscribed: subscribed}
	for _, n := range records {
		if n["enabled"] != false {
			out.Nodes = append(out.Nodes, api.Obj(n["outbound"]))
		}
	}
	return out, nil
}

// Assign tags once for both publishing and reporting. Only enabled nodes
// reserve names, and each source resolves its own detours.
func mergeRecords(s *api.State, a []api.M) ([]api.M, map[string]bool, error) {
	out := []api.M{}
	seen := map[string]bool{}
	subscribed := map[string]bool{}
	add := func(nodes []api.M, external bool) {
		mapping := map[string]string{}
		start := len(out)
		for _, n := range nodes {
			o := maps.Clone(api.Obj(n["outbound"]))
			if o == nil {
				continue
			}
			rec := maps.Clone(n)
			rec["outbound"] = o
			rec["tier"] = api.Or(api.S(n, "tier"), "standard")
			rec["tags"] = api.Strings(n["tags"])
			out = append(out, rec)
			if n["enabled"] == false {
				continue
			}
			base := api.Or(api.S(o, "tag"), "node")
			tag := base
			for i := 2; seen[tag]; i++ {
				tag = fmt.Sprintf("%s #%d", base, i)
			}
			seen[tag] = true
			if external {
				subscribed[tag] = true
			}
			if mapping[base] == "" {
				mapping[base] = tag
			}
			o["tag"] = tag
		}
		for _, rec := range out[start:] {
			o := api.Obj(rec["outbound"])
			if d := mapping[api.S(o, "detour")]; d != "" {
				o["detour"] = d
			}
		}
	}
	add(a, false)
	s.Subs.RLock()
	defer s.Subs.RUnlock()
	subs, err := ReadList(s.SecretsDir, "subscriptions.json", "subscriptions")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return out, subscribed, err
	}
	var cacheErr error
	for _, sub := range subs {
		id := api.S(sub, "id")
		if id == "" || sub["enabled"] == false {
			continue
		}
		obs, err := ReadList(s.SecretsDir, Cache(id), "outbounds")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			cacheErr = err
			continue
		}
		name := api.Or(api.S(sub, "name"), id)
		tier := strings.ToLower(api.S(sub, "tier"))
		if tier != "standard" && tier != "premium" {
			tier = "bulk"
		}
		tags := api.Unique(append([]string{"sub:" + SubscriptionSlug(name, id)}, api.Strings(sub["tags"])...))
		for i, o := range obs {
			NormalizeSubscriptionDetour(o)
			obs[i] = api.M{"subscription_id": id, "source_tag": api.S(o, "tag"), "outbound": o, "enabled": true, "tier": tier, "tags": slices.Clone(tags)}
		}
		add(obs, true)
	}
	return out, subscribed, cacheErr
}

func rawStringCheck(m api.M, k string) (string, bool) {
	if m == nil {
		return "", true
	}
	v, exists := m[k]
	if !exists || v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

func socks5SpecFromMap(o api.M) render.SOCKS5Spec {
	tls := api.Obj(o["tls"])
	real := api.Obj(tls["reality"])
	uot := o["uot"] == true || api.Obj(o["uot"])["enabled"] == true
	user, okU := rawStringCheck(o, "username")
	pass, okP := rawStringCheck(o, "password")
	netVal, okN := rawStringCheck(o, "network")
	sni, okS := rawStringCheck(tls, "server_name")
	tag, okT := rawStringCheck(o, "tag")
	srv, okSrv := rawStringCheck(o, "server")
	pin, okPin := rawStringCheck(o, "_tls_pin_sha256")
	ver, okV := "", true
	if v, exists := o["version"]; exists && v != nil {
		switch x := v.(type) {
		case string:
			ver = x
		case float64:
			if x == float64(int(x)) {
				ver = fmt.Sprint(int(x))
			} else {
				okV = false
			}
		case int:
			ver = fmt.Sprint(x)
		default:
			okV = false
		}
	}
	return render.SOCKS5Spec{
		Tag:         tag,
		Server:      srv,
		Port:        o["server_port"],
		Version:     ver,
		Network:     netVal,
		Username:    user,
		Password:    pass,
		InvalidType: !okU || !okP || !okN || !okS || !okT || !okSrv || !okPin || !okV,
		UOT:         uot,
		TLS:         tls["enabled"] == true,
		SNI:         sni,
		Reality:     real["enabled"] == true,
		TLSPin:      pin,
	}
}

func snellSpecFromMap(o api.M) render.SnellSpec {
	tag, okT := rawStringCheck(o, "tag")
	srv, okSrv := rawStringCheck(o, "server")
	psk, okP := rawStringCheck(o, "psk")
	userKey, okUK := rawStringCheck(o, "userkey")
	ob, okOb1 := rawStringCheck(o, "obfs")
	obMode, okOb2 := rawStringCheck(o, "obfs_mode")
	if ob == "" {
		ob = obMode
	}
	obHost, okOh := rawStringCheck(o, "obfs_host")
	obURI, okOu := rawStringCheck(o, "obfs_uri")
	mode, okM := rawStringCheck(o, "mode")
	pref, okPref := rawStringCheck(o, "dns_ip_preference")
	pin, okPin := rawStringCheck(o, "_tls_pin_sha256")
	ver, okV := 1, true
	if v, exists := o["version"]; exists && v != nil {
		ver, okV = parseStrictInt(v)
	}
	udpPort, okUP := 0, true
	if v, exists := o["udp_port"]; exists && v != nil {
		udpPort, okUP = parseStrictInt(v)
		if okUP && (udpPort < 1 || udpPort > 65535) {
			okUP = false
		}
	}
	hasReuse, reuseVal, okR := false, false, true
	if v, exists := o["reuse"]; exists && v != nil {
		reuseVal, okR = v.(bool)
		hasReuse = okR
	}
	tfoVal, okTFO1, okTFO2 := false, true, true
	hasTFO1 := false
	if v, exists := o["tfo"]; exists && v != nil {
		tfoVal, okTFO1 = v.(bool)
		hasTFO1 = okTFO1
	}
	if v, exists := o["tcp_fast_open"]; exists && v != nil {
		var tfo2 bool
		tfo2, okTFO2 = v.(bool)
		if !hasTFO1 {
			tfoVal = tfo2
		}
	}
	hasUnexpectedLayer := o != nil && (o["tls"] != nil || o["transport"] != nil)
	return render.SnellSpec{
		Tag:             tag,
		Server:          srv,
		Port:            o["server_port"],
		PSK:             psk,
		UserKey:         userKey,
		Version:         ver,
		HasReuse:        hasReuse,
		Reuse:           reuseVal,
		TFO:             tfoVal,
		UDPPort:         udpPort,
		Obfs:            ob,
		ObfsHost:        obHost,
		ObfsURI:         obURI,
		Mode:            mode,
		DNSIPPreference: pref,
		InvalidType:     !okT || !okSrv || !okP || !okUK || !okOb1 || !okOb2 || !okOh || !okOu || !okM || !okPref || !okPin || !okV || !okUP || !okR || !okTFO1 || !okTFO2 || hasUnexpectedLayer || strings.TrimSpace(pin) != "",
	}
}

func Compat(o api.M, targetCompat ...any) api.M {
	t := strings.ToLower(api.S(o, "type"))
	trObj := api.Obj(o["transport"])
	tr := strings.ToLower(api.S(trObj, "type"))
	surge := false
	switch t {
	case "vmess", "trojan":
		surge = tr == "" || tr == "ws"
	case "vless":
		tls := api.Obj(o["tls"])
		real := api.Obj(tls["reality"])
		headers := api.Obj(trObj["headers"])
		surge = render.SurgeVLESSCompatible(render.SurgeVLESSSpec{
			Tag:             api.S(o, "tag"),
			Server:          api.S(o, "server"),
			Port:            o["server_port"],
			UUID:            api.S(o, "uuid"),
			Flow:            api.S(o, "flow"),
			TLS:             tls["enabled"] == true,
			SNI:             api.S(tls, "server_name"),
			Reality:         real["enabled"] == true,
			RealityKey:      api.S(real, "public_key"),
			RealityShortID:  api.S(real, "short_id"),
			Transport:       tr,
			WSPath:          api.S(trObj, "path"),
			WSHost:          api.Or(api.S(headers, "Host"), api.S(headers, "host")),
			GRPCServiceName: api.S(trObj, "service_name"),
		})
	case "anytls":
		surge = true
	case "hysteria2":
		surge = api.Obj(o["obfs"]) == nil
	case "shadowsocks":
		if render.IsShadowTLSPlugin(api.S(o, "plugin")) {
			spec := render.ParseShadowTLSPluginOpts(api.S(o, "plugin_opts"))
			surge = render.SurgeShadowTLSCompatible(spec, api.S(o, "tag"), api.S(o, "server"), o["server_port"], api.S(o, "method"), api.S(o, "password"))
		} else {
			method := strings.ToLower(api.S(o, "method"))
			surge = slices.Contains([]string{"", "simple-obfs", "obfs", "obfs-local"}, strings.ToLower(api.S(o, "plugin"))) && (!strings.HasPrefix(method, "2022-") || method == "2022-blake3-aes-128-gcm" || method == "2022-blake3-aes-256-gcm")
		}
	case "socks":
		surge = render.SurgeSOCKS5Compatible(socks5SpecFromMap(o))
	case "snell":
		surge = render.SurgeSnellCompatible(snellSpecFromMap(o))
	}
	clash := slices.Contains([]string{"trojan", "vless", "vmess", "anytls", "tuic", "hysteria2", "shadowsocks"}, t)
	if t == "socks" {
		clash = render.ClashSOCKS5Compatible(socks5SpecFromMap(o))
	} else if t == "snell" {
		clash = render.ClashSnellCompatible(snellSpecFromMap(o))
	} else if t == "shadowsocks" && render.IsShadowTLSPlugin(api.S(o, "plugin")) {
		port := api.Int(o["server_port"])
		clash = strings.TrimSpace(api.S(o, "server")) != "" && port > 0 && port <= 65535 &&
			render.ClashShadowTLSCompatible(render.ParseShadowTLSPluginOpts(api.S(o, "plugin_opts")))
	}
	pin := api.S(o, "_tls_pin_sha256") != ""
	snellSingboxOK := false
	if t == "snell" {
		specOK := render.SingboxSnellCompatible(snellSpecFromMap(o))
		if len(targetCompat) == 0 {
			snellSingboxOK = specOK
		} else {
			snellSingboxOK = specOK && render.SingboxSnellEnabled(targetCompat[0])
		}
	}
	singboxOK := (slices.Contains([]string{"trojan", "vless", "vmess", "anytls", "tuic", "hysteria2", "shadowsocks", "http"}, t) ||
		(t == "socks" && api.Obj(o["tls"])["enabled"] != true) ||
		snellSingboxOK) &&
		(!pin || api.Obj(o["tls"])["insecure"] == true)
	if t == "shadowsocks" && render.IsShadowTLSPlugin(api.S(o, "plugin")) {
		singboxOK = singboxOK && render.SingboxShadowTLSCompatible(render.ParseShadowTLSPluginOpts(api.S(o, "plugin_opts")))
	}
	return api.M{"singbox": singboxOK, "clash": clash, "surge": surge && !pin}
}

func Match(region api.M, obs []api.M, client string, targetCompat ...any) []string {
	filter, _ := render.Filter(api.S(region, "filter"))
	prefer, valid := render.Filter(api.S(region, "prefer"))
	head, tail := []string{}, []string{}
	for _, o := range obs {
		tag := api.S(o, "tag")
		if filter(tag) && Compat(o, targetCompat...)[client] == true {
			if valid && prefer(tag) {
				head = append(head, tag)
			} else {
				tail = append(tail, tag)
			}
		}
	}
	return append(head, tail...)
}

func Regions(p api.M, obs []api.M, targetCompat ...any) ([]api.M, map[string][]string) {
	return regions(p, obs, nil, targetCompat...)
}

func regions(p api.M, obs []api.M, surge map[string]bool, targetCompat ...any) ([]api.M, map[string][]string) {
	preview := []api.M{}
	by := map[string][]string{}
	for _, x := range api.Arr(api.Obj(p["regions"])["list"]) {
		r := api.Obj(x)
		name := api.S(r, "name")
		all := Match(r, obs, "singbox", targetCompat...)
		seenInRegion := map[string]bool{}
		for _, t := range all {
			by[t] = append(by[t], name)
			seenInRegion[t] = true
		}
		compatible := Match(r, obs, "surge", targetCompat...)
		if surge != nil {
			compatible = slices.DeleteFunc(compatible, func(tag string) bool { return !surge[tag] })
		}
		for _, t := range compatible {
			if !seenInRegion[t] {
				by[t] = append(by[t], name)
				seenInRegion[t] = true
			}
		}
		for _, t := range Match(r, obs, "clash", targetCompat...) {
			if !seenInRegion[t] {
				by[t] = append(by[t], name)
				seenInRegion[t] = true
			}
		}
		preview = append(preview, api.M{"name": name, "filter": api.S(r, "filter"), "prefer": api.S(r, "prefer"), "matched_all": all, "matched_surge": compatible})
	}
	return preview, by
}

func Mask(o api.M, regions []string, targetCompat ...any) api.M {
	tls, tr := api.Obj(o["tls"]), api.Obj(o["transport"])
	real := api.Obj(tls["reality"])["enabled"] == true
	typ := strings.ToLower(api.S(o, "type"))
	label, mode := api.S(o, "type"), "none"
	if typ == "snell" {
		label = fmt.Sprintf("snell-v%d", max(1, api.Int(o["version"])))
	} else if real {
		mode = "reality"
		label += "-reality"
	} else if tls["enabled"] == true {
		mode = "tls"
	}
	mask := ""
	if api.S(o, "password") != "" || api.S(o, "uuid") != "" || api.S(o, "username") != "" || api.S(o, "psk") != "" || api.S(o, "userkey") != "" {
		mask = "••••••••"
	}
	snellVer := 0
	snellObfs := ""
	if typ == "snell" {
		snellVer = max(1, api.Int(o["version"]))
		snellObfs = api.S(o, "obfs")
	}
	var reuseVal any
	if b, ok := o["reuse"].(bool); ok {
		reuseVal = b
	}
	return api.M{
		"tag":                        api.S(o, "tag"),
		"detour":                     api.S(o, "detour"),
		"type":                       api.S(o, "type"),
		"server":                     api.S(o, "server"),
		"server_port":                api.Int(o["server_port"]),
		"proto_label":                label,
		"security_mode":              mode,
		"tls_enabled":                tls["enabled"] == true,
		"sni":                        api.S(tls, "server_name"),
		"insecure":                   tls["insecure"] == true,
		"alpn":                       api.Strings(tls["alpn"]),
		"fingerprint":                api.S(api.Obj(tls["utls"]), "fingerprint"),
		"reality_enabled":            real,
		"reality_public_key_preview": "",
		"flow":                       api.S(o, "flow"),
		"method":                     api.S(o, "method"),
		"alter_id":                   api.Int(o["alter_id"]),
		"security":                   api.S(o, "security"),
		"transport_type":             api.S(tr, "type"),
		"ws_host":                    api.S(api.Obj(tr["headers"]), "Host"),
		"ws_path":                    api.S(tr, "path"),
		"grpc_service_name":          api.S(tr, "service_name"),
		"snell_version":              snellVer,
		"reuse":                      reuseVal,
		"tfo":                        o["tfo"] == true,
		"udp_port":                   api.Int(o["udp_port"]),
		"snell_obfs":                 snellObfs,
		"obfs_host":                  api.S(o, "obfs_host"),
		"obfs_uri":                   api.S(o, "obfs_uri"),
		"snell_mode":                 api.S(o, "mode"),
		"dns_ip_preference":          api.S(o, "dns_ip_preference"),
		"has_secret":                 mask != "",
		"secret_masked":              mask,
		"client_compat":              Compat(o, targetCompat...),
		"matched_regions":            append([]string{}, regions...),
		"has_obfs":                   (o["obfs"] != nil && o["obfs"] != "") || o["plugin"] != nil,
	}
}

func Register(m *http.ServeMux, s *api.State, analyze detourAnalyzer, compatFn ...func() any) {
	for _, path := range []string{
		"GET /api/nodes",
		"POST /api/nodes",
		"POST /api/nodes/import-uri",
		"PUT /api/nodes/{id}",
		"PATCH /api/nodes/{id}/toggle",
		"DELETE /api/nodes/{id}",
		"POST /api/nodes/reorder",
		"GET /api/nodes/subscription-links",
	} {
		api.Bind(m, path, func(r *http.Request, b api.M) (api.M, *api.Failure) {
			p, _, _ := s.Policy()
			meta, tok, legacy := tokens(s)
			if strings.HasSuffix(path, "/subscription-links") {
				return links(s, r, p, meta, tok, legacy), nil
			}
			s.Nodes.Lock()
			defer s.Nodes.Unlock()
			a, e := manual(s)
			if e != nil {
				return api.Fail(500, "节点读取失败")
			}
			res := api.M{"devices": api.Default(p["devices"], api.M{}), "subscription": meta}
			id := r.PathValue("id")
			idx := slices.IndexFunc(a, func(n api.M) bool { return api.S(n, "id") == id })
			if id != "" && idx < 0 {
				return api.Fail(404, "节点不存在")
			}
			before := slices.Clone(a)
			switch {
			case strings.HasSuffix(path, "/import-uri"):
				raw := api.S(b, "uris")
				if !IsPlainProxyInput(raw) {
					raw = Decode(raw)
				}
				ids := []string{}
				for _, line := range strings.Split(raw, "\n") {
					line = strings.TrimSpace(line)
					if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.EqualFold(line, "[Proxy]") {
						continue
					}
					o := Parse(line)
					if o == nil {
						return api.Bad("无效节点 URI 或 Surge Snell 配置行")
					}
					n := record(o, api.M{})
					a = append(a, n)
					ids = append(ids, api.S(n, "id"))
				}
				if len(ids) == 0 {
					return api.Bad("未解析到有效节点 URI")
				}
				res["imported_ids"] = ids
			case strings.HasSuffix(path, "/reorder"):
				ids := api.Strings(b["ids"])
				slices.SortStableFunc(a, func(x, y api.M) int {
					rank := func(n api.M) int {
						i := slices.Index(ids, api.S(n, "id"))
						if i < 0 {
							return len(ids)
						}
						return i
					}
					return rank(x) - rank(y)
				})
			case r.Method == "DELETE":
				a = slices.Delete(a, idx, idx+1)
			case r.Method == "PATCH":
				if _, ok := b["enabled"].(bool); !ok {
					return api.Fail(422, "enabled 必须为布尔值")
				}
				a[idx] = maps.Clone(a[idx])
				a[idx]["enabled"] = b["enabled"]
			case r.Method != "GET":
				var old api.M
				if id != "" {
					old = api.Obj(a[idx]["outbound"])
				}
				if _, issue := nodeDetour(b, old); issue != "" {
					return api.Bad(issue)
				}
				o := Build(b, old)
				if o == nil {
					return api.Bad("节点字段或密钥无效")
				}
				n := record(o, b)
				if id == "" {
					a = append(a, n)
					res["created_id"] = n["id"]
				} else {
					n["id"] = id
					a[idx] = n
				}
			}
			merged, err := merge(s, a)
			if err != nil {
				return api.Fail(500, "订阅缓存读取失败")
			}
			view := nodeView(a, merged, analyze(p, merged.Nodes))
			if r.Method != "GET" {
				if issue := view.checkChanges(s, p, before, a, api.Or(id, api.S(res, "created_id")), analyze); issue != "" {
					return api.Bad(issue)
				}
				if save(s, a) != nil {
					return api.Fail(500, "节点保存失败")
				}
			}
			var targetCompat []any
			if len(compatFn) > 0 && compatFn[0] != nil {
				targetCompat = []any{compatFn[0]()}
			}
			preview, by := regions(p, merged.Nodes, view.Surge, targetCompat...)
			masked := view.mask(a, by, targetCompat...)
			for i, tag := range disabledProbeTags(a, merged.Nodes) {
				if tag != api.S(masked[i], "tag") {
					masked[i]["probe_tag"] = tag
				}
			}
			res["nodes"] = masked
			res["detour_options"] = view.options
			res["regions_preview"] = preview
			return res, nil
		})
	}
}

func tokens(s *api.State) (api.M, string, string) {
	data, _ := s.LoadTokens()
	legacy := api.Or(s.Config.LegacySubPrefix, api.S(data, "legacy_prefix"))
	tok := ""
	count := 0
	for _, x := range api.Arr(data["tokens"]) {
		t := api.Obj(x)
		if t["enabled"] != false {
			count++
			tok = api.Or(tok, api.S(t, "token"))
		}
	}
	mask := func(v string, n, size int) string {
		if v == "" {
			return ""
		}
		dots := strings.Repeat("•", size)
		if len(v) < n*2+2 {
			return dots
		}
		return v[:n] + dots + v[len(v)-n:]
	}
	return api.M{
		"has_token":            tok != "",
		"token_masked":         mask(tok, 4, 8),
		"token_count":          count,
		"legacy_enabled":       legacy != "",
		"legacy_prefix_masked": mask(legacy, 3, 4),
	}, tok, legacy
}

func links(s *api.State, r *http.Request, p, meta api.M, tok, legacy string) api.M {
	reveal := yes(r.URL.Query().Get("reveal"))
	if !reveal || tok == "" {
		tok = "<TOKEN>"
	}
	if !reveal && legacy != "" {
		legacy = "<LEGACY_PREFIX>"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	forwarded, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	if proto := strings.ToLower(strings.TrimSpace(forwarded)); proto == "http" || proto == "https" {
		scheme = proto
	}
	base := api.Or(s.Runtime().SubBaseURL, scheme+"://"+r.Host)
	res := api.M{"revealed": reveal, "meta": meta, "legacy_url": ""}
	a := []api.M{}
	counts := map[string]int{}
	seen := map[string]bool{}
	add := func(t, d, label, grant string) {
		key := strings.ToLower(d + ":" + t)
		if seen[key] {
			return
		}
		seen[key] = true
		token := tok
		v := api.M{"device": d, "label": label, "target": t}
		if grant != "" {
			token = "<DEVICE_TOKEN>"
			v["grant_id"] = grant
			v["requires_device_token"] = true
			v["has_active_token"] = counts[key] > 0
			v["active_token_count"] = counts[key]
		}
		u := base + "/sub?token=" + token + "&target=" + t
		if d != "" {
			u += "&device=" + d
		}
		v["url"] = u
		a = append(a, v)
	}
	s.Live.RLock()
	defer s.Live.RUnlock()
	s.Remote.RLock()
	defer s.Remote.RUnlock()
	isolated := s.RemoteAccessEnabled()
	if !isolated {
		add("singbox", "", "sing-box (代理网关)", "")
	}
	add("clash", "", "Mihomo (Clash 通用)", "")
	add("surge", "", "Surge (通用)", "")
	if isolated {
		res["remote_access_enabled"] = true
		var active, rev api.M
		store.ReadJSON(s.SecretsDir, "remote-access/active.json", &active)
		store.ReadJSON(s.SecretsDir, "remote-access/revocations.json", &rev)
		var tokens api.M
		store.ReadJSON(s.SecretsDir, "remote-access/tokens.json", &tokens)
		revoked := func(field, id string) bool {
			_, ok := api.Obj(rev[field])[id]
			return ok || slices.Contains(api.Strings(rev[field]), id)
		}
		for _, x := range api.Arr(tokens["tokens"]) {
			t := api.Obj(x)
			exp, err := time.Parse(time.RFC3339, api.S(t, "expires_at"))
			if t["revoked"] == true || revoked("token_ids", api.S(t, "token_id")) || api.S(t, "expires_at") != "" && (err != nil || !exp.After(time.Now())) {
				continue
			}
			counts[strings.ToLower(api.S(t, "device_id")+":"+api.S(t, "target"))]++
		}
		for _, x := range api.Arr(api.Default(api.Obj(active["config"])["grants"], active["grants"])) {
			g := api.Obj(x)
			id := api.S(g, "id")
			d := api.S(g, "device_id")
			exp, err := time.Parse(time.RFC3339, api.S(g, "expires_at"))
			if g["enabled"] == false || id == "" || !api.Device(d) || revoked("grant_ids", id) || revoked("opaque_user_ids", api.S(g, "opaque_user_id")) || revoked("credential_refs", api.S(g, "credential_ref")) || api.S(g, "expires_at") != "" && (err != nil || !exp.After(time.Now())) {
				continue
			}
			for _, t := range api.Strings(g["targets"]) {
				if t == "clash" || t == "surge" {
					add(t, d, api.Or(api.S(api.Obj(api.Obj(p["devices"])[d]), "name"), d)+" · "+t+"（专属设备令牌）", id)
				}
			}
		}
	} else {
		if legacy != "" {
			res["legacy_url"] = base + "/" + legacy + "/share/file/proxy-config"
		}
		for d, v := range api.Obj(p["devices"]) {
			if !api.Device(d) {
				continue
			}
			for _, client := range api.Strings(api.Obj(v)["clients"]) {
				t := "clash"
				if strings.EqualFold(client, "surge") {
					t = "surge"
				}
				add(t, d, api.Or(api.S(api.Obj(v), "name"), d)+" · "+client+"（含回家 WG）", "")
			}
		}
	}
	res["links"] = a
	return res
}

func Fingerprint(a []api.M) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(a)
	return fmt.Sprintf("%x", sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))))
}

func Dirty(s *api.State, m api.M) bool {
	return api.S(m, "nodes_fingerprint") != "" && Fingerprint(All(s)) != api.S(m, "nodes_fingerprint")
}
