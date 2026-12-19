package dns

import (
	"strings"
	"testing"
)

func TestFormatUpstreamInvalidError(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "内置 DNS 上游参数无效"},
		{"too_many", "too many fallback upstreams: maximum is 5", "备用上游数量超出上限"},
		{"empty_upstream", "DNS upstream cannot be empty", "主上游 DNS 不能为空"},
		{"self_loop", `invalid DNS upstream "127.0.0.1:53": points to built-in DNS listen address (self-loop)`, "上游地址不能指向内置 DNS 自身监听端口，请避免形成解析环路"},
		{"unspecified", `invalid DNS upstream "0.0.0.0:53": unspecified IP address is not allowed`, "上游地址不能使用未指定 IP 地址"},
		{"multicast", `invalid DNS upstream "224.0.0.1:53": multicast IP address is not allowed`, "上游地址不能使用组播 IP 地址"},
		{"broadcast", `invalid DNS upstream "255.255.255.255:53": broadcast IP address is not allowed`, "上游地址不能使用广播 IP 地址"},
		{"zone", `invalid DNS upstream "fe80::1%eth0": IP zone is not allowed`, "上游地址不能包含 IPv6 作用域标识"},
		{"scheme", `invalid DNS upstream "http://1.1.1.1": scheme or path is not allowed`, "上游地址不能包含协议前缀或路径"},
		{"whitespace", `invalid DNS upstream "1.1.1.1 2.2.2.2": whitespace or control character is not allowed`, "上游地址不能包含空白或控制字符"},
		{"brackets", `invalid DNS upstream "[127.0.0.1]:53": brackets require an IPv6 address`, "上游地址方括号格式仅支持 IPv6 地址"},
		{"port", `invalid DNS upstream port in "1.1.1.1:99999"`, "上游地址端口无效（端口范围需为 1-65535）"},
		{"host", `invalid DNS upstream host in "-bad.example:53"`, "上游地址主机名或 IP 无效"},
		{"fallback_unknown", "unexpected raw english gateway failure details", "内置 DNS 上游地址无效"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatUpstreamInvalidError(tc.in)
			if got != tc.want {
				t.Fatalf("formatUpstreamInvalidError(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if tc.name == "too_many" && strings.Contains(got, "5") {
				t.Fatalf("too_many error must not hardcode 5: %q", got)
			}
			if tc.name == "fallback_unknown" && strings.Contains(got, "unexpected") {
				t.Fatalf("fallback error must not append raw English msg: %q", got)
			}
		})
	}
}
