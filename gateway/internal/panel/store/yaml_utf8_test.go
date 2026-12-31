package store

import (
	"bytes"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCanonicalYAMLRestoresUTF8EmojisSafely(t *testing.T) {
	input := strings.Join([]string{
		`# 注释里的字面量 \U0001F680 绝不能被替换`,
		`version: 1`,
		`settings:`,
		`  ruleset_download_detour: "\U0001F680 默认代理" # 行尾 \U0001F9E0 保持原样`,
		`  single_quote_literal: '\U0001F680 literal single'`,
		`  escaped_backslash_literal: "\\U0001F680 literal double"`,
		`  keep_double_ascii: "plain-ascii"`,
		`  keep_single_ascii: 'single-ascii'`,
		`  keep_bare_ascii: bare-ascii`,
		`  with_apostrophe: "\U0001F680 O'Reilly's proxy"`,
		`  with_zwj: "\U0001F468\u200d\U0001F4BB 开发者"`,
		`  with_controls: "\U0001F680 line1\n\t\U0001F3AE line2 \\U0001F680"`,
		`  block_literal: |`,
		`    keep \U0001F680 inside block`,
		`    and "\U0001F9E0" untouched`,
		`  folded_block: >-`,
		`    folded \U0001F3AE stays literal`,
		`  long_plain: this is a very long plain scalar value that wraps onto another line and mentions "\U0001F680" literally without quoting`,
		`regions:`,
		`  list:`,
		`    - name: "\U0001F1ED\U0001F1F0 香港节点"`,
		`      filter: '(?i)^(?=.*(?:🇭🇰|香港|Hong\s*Kong)).*$'`,
		`    - name: "\U0001F1EF\U0001F1F5 日本节点"`,
		`      filter: "(?i)^(?=.*(?:\U0001F1EF\U0001F1F5|日本|Japan|O'Tokyo)).*$"`,
		`scenes:`,
		`  - name: "\U0001F9E0 AI 工具"`,
		`    options:`,
		`      - "\U0001F1ED\U0001F1F0 香港节点"`,
		`      - "\U0001F1EF\U0001F1F5 日本节点"`,
		`  - name: "\U0001F3AE 游戏加速"`,
		`    options:`,
		`      - "\U0001F680 默认代理"`,
		`custom_map:`,
		`  "\U0001F680 键名": "\U0001F9E0 键值"`,
		`final: "\U0001F420 漏网之鱼"`,
		``,
	}, "\n")

	out, err := CanonicalYAML([]byte(input))
	if err != nil {
		t.Fatalf("CanonicalYAML failed: %v", err)
	}
	got := string(out)

	// 1. Readable 4-byte Emojis are restored and plain single-quoted scalars are preferred.
	for _, want := range []string{
		`ruleset_download_detour: '🚀 默认代理' # 行尾 \U0001F9E0 保持原样`,
		`with_apostrophe: '🚀 O''Reilly''s proxy'`,
		`with_zwj: '👨‍💻 开发者'`,
		`name: '🇭🇰 香港节点'`,
		`filter: '(?i)^(?=.*(?:🇭🇰|香港|Hong\s*Kong)).*$'`,
		`name: '🇯🇵 日本节点'`,
		`filter: '(?i)^(?=.*(?:🇯🇵|日本|Japan|O''Tokyo)).*$'`,
		`name: '🧠 AI 工具'`,
		`name: '🎮 游戏加速'`,
		`'🚀 键名': '🧠 键值'`,
		`final: '🐠 漏网之鱼'`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected output to contain %q\n--- got ---\n%s", want, got)
		}
	}

	// 2. Control-character scalars stay double-quoted while restoring real emojis
	//    and keeping escaped literal backslashes intact.
	if !strings.Contains(got, `with_controls: "🚀 line1\n\t🎮 line2 \\U0001F680"`) {
		t.Fatalf("unexpected control scalar output:\n%s", got)
	}

	// 3. Comments, single-quoted literals, double-quoted escaped backslashes,
	//    block scalars, and existing non-Emoji scalar quoting stay untouched.
	for _, preserved := range []string{
		`# 注释里的字面量 \U0001F680 绝不能被替换`,
		`single_quote_literal: '\U0001F680 literal single'`,
		`escaped_backslash_literal: "\\U0001F680 literal double"`,
		`keep_double_ascii: "plain-ascii"`,
		`keep_single_ascii: 'single-ascii'`,
		`keep_bare_ascii: bare-ascii`,
		`keep \U0001F680 inside block`,
		`and "\U0001F9E0" untouched`,
		`folded \U0001F3AE stays literal`,
		`mentions "\U0001F680" literally`,
	} {
		if !strings.Contains(got, preserved) {
			t.Fatalf("expected literal construct %q to remain untouched\n--- got ---\n%s", preserved, got)
		}
	}

	// 4. Semantic equivalence round-trip check.
	var origVal, gotVal any
	if err := yaml.Unmarshal([]byte(input), &origVal); err != nil {
		t.Fatalf("unmarshal input: %v", err)
	}
	if err := yaml.Unmarshal(out, &gotVal); err != nil {
		t.Fatalf("unmarshal canonical output: %v", err)
	}
	if !YAMLValuesEqual(origVal, gotVal) {
		t.Fatalf("round-trip semantic mismatch:\norig=%#v\ngot=%#v", origVal, gotVal)
	}

	// 5. Strict idempotency.
	again, err := CanonicalYAML(out)
	if err != nil {
		t.Fatalf("second CanonicalYAML failed: %v", err)
	}
	if !bytes.Equal(out, again) {
		t.Fatalf("CanonicalYAML is not idempotent:\n--- first ---\n%s\n--- second ---\n%s", out, again)
	}
}

func TestCanonicalYAMLStarterHasNoSupplementaryEscapes(t *testing.T) {
	out, err := CanonicalYAML(starter)
	if err != nil {
		t.Fatalf("CanonicalYAML(starter) failed: %v", err)
	}
	if bytes.Contains(out, []byte(`\U000`)) {
		t.Fatalf("starter canonical YAML still contains \\U000 escapes:\n%s", out)
	}
	var origVal, gotVal any
	if err := yaml.Unmarshal(starter, &origVal); err != nil {
		t.Fatalf("unmarshal starter: %v", err)
	}
	if err := yaml.Unmarshal(out, &gotVal); err != nil {
		t.Fatalf("unmarshal canonical starter: %v", err)
	}
	if !YAMLValuesEqual(origVal, gotVal) {
		t.Fatalf("starter round-trip semantic mismatch")
	}
}

func TestRestoreReadableYAMLFallsBackConservativelyOnVerificationFailure(t *testing.T) {
	encoded := []byte("version: 1\nfinal: \"\\U0001F680 默认代理\"\n")

	t.Run("invalid syntax falls back to encoded", func(t *testing.T) {
		got := restoreReadableYAML(encoded, func([]byte) []byte {
			return []byte("version: [unterminated\n")
		})
		if !bytes.Equal(got, encoded) {
			t.Fatalf("expected fallback to encoded bytes\ngot:  %q\nwant: %q", got, encoded)
		}
	})

	t.Run("multi-document output falls back to encoded", func(t *testing.T) {
		got := restoreReadableYAML(encoded, func(in []byte) []byte {
			return append(append([]byte(nil), in...), []byte("---\nextra: 1\n")...)
		})
		if !bytes.Equal(got, encoded) {
			t.Fatalf("expected fallback to encoded bytes on multi-doc\ngot:  %q\nwant: %q", got, encoded)
		}
	})

	t.Run("semantic mismatch falls back to encoded", func(t *testing.T) {
		got := restoreReadableYAML(encoded, func([]byte) []byte {
			return []byte("version: 1\nfinal: 'mutated value'\n")
		})
		if !bytes.Equal(got, encoded) {
			t.Fatalf("expected fallback to encoded bytes on semantic mismatch\ngot:  %q\nwant: %q", got, encoded)
		}
		var parsed map[string]any
		if err := yaml.Unmarshal(got, &parsed); err != nil {
			t.Fatalf("fallback bytes must remain valid YAML: %v", err)
		}
		if parsed["final"] != "🚀 默认代理" {
			t.Fatalf("unexpected fallback decoded value: %#v", parsed["final"])
		}
	})

	t.Run("valid UTF-8 restoration returns readable output", func(t *testing.T) {
		got := restoreReadableYAML(encoded, unescapeYAMLSupplementaryRunes)
		want := []byte("version: 1\nfinal: '🚀 默认代理'\n")
		if !bytes.Equal(got, want) {
			t.Fatalf("expected readable UTF-8 YAML\ngot:  %q\nwant: %q", got, want)
		}
	})
}
