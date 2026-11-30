package wafop

import (
	"encoding/json"
	"strings"
	"testing"
)

// rulesOptions 是规则回读测试的完整入参（三类规则各两条，便于断言顺序与逐字一致）。
func rulesOptions() P1Options {
	return P1Options{
		UAPatterns:    []string{"sqlmap", "^nikto"},
		BlockScanners: []string{"/.git/", "/wp-admin/"},
		RefererAllow:  []string{"example.com", "*.example.com"},
	}
}

// requireRulesEqual 断言解析结果与入参逐字一致（列表顺序、元素字符串均不变）。
func requireRulesEqual(t *testing.T, label string, got, want P1Options) {
	t.Helper()
	if len(got.UAPatterns) != len(want.UAPatterns) {
		t.Fatalf("%s uaPatterns = %v，期望 %v", label, got.UAPatterns, want.UAPatterns)
	}
	for index := range want.UAPatterns {
		if got.UAPatterns[index] != want.UAPatterns[index] {
			t.Fatalf("%s uaPatterns[%d] = %q，期望逐字 %q", label, index, got.UAPatterns[index], want.UAPatterns[index])
		}
	}
	if len(got.BlockScanners) != len(want.BlockScanners) {
		t.Fatalf("%s blockScanners = %v，期望 %v", label, got.BlockScanners, want.BlockScanners)
	}
	for index := range want.BlockScanners {
		if got.BlockScanners[index] != want.BlockScanners[index] {
			t.Fatalf("%s blockScanners[%d] = %q，期望逐字 %q", label, index, got.BlockScanners[index], want.BlockScanners[index])
		}
	}
	if len(got.RefererAllow) != len(want.RefererAllow) {
		t.Fatalf("%s refererAllow = %v，期望 %v", label, got.RefererAllow, want.RefererAllow)
	}
	for index := range want.RefererAllow {
		if got.RefererAllow[index] != want.RefererAllow[index] {
			t.Fatalf("%s refererAllow[%d] = %q，期望逐字 %q", label, index, got.RefererAllow[index], want.RefererAllow[index])
		}
	}
}

// TestParseP1RulesRoundTrip 渲染 → 解析必须无损：三类规则与入参逐字一致。
func TestParseP1RulesRoundTrip(t *testing.T) {
	options := rulesOptions()
	mapsContent, err := RenderP1Maps(options)
	if err != nil {
		t.Fatalf("渲染声明面失败：%v", err)
	}
	serverContent, err := RenderP1Server(options)
	if err != nil {
		t.Fatalf("渲染执行面失败：%v", err)
	}
	rules, err := parseP1Rules(mapsContent, serverContent)
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	requireRulesEqual(t, "roundtrip", P1Options{
		UAPatterns: rules.UAPatterns, BlockScanners: rules.BlockScanners, RefererAllow: rules.RefererAllow,
	}, options)
}

// TestParseP1RulesOnlyOneRuleSet 只落一类规则时，另一类为空数组而不是 nil。
func TestParseP1RulesOnlyOneRuleSet(t *testing.T) {
	options := P1Options{UAPatterns: []string{"sqlmap"}, BlockScanners: []string{"/.env/"}}
	mapsContent, err := RenderP1Maps(options)
	if err != nil {
		t.Fatalf("渲染声明面失败：%v", err)
	}
	serverContent, err := RenderP1Server(options)
	if err != nil {
		t.Fatalf("渲染执行面失败：%v", err)
	}
	rules, err := parseP1Rules(mapsContent, serverContent)
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(rules.UAPatterns) == 0 {
		t.Fatalf("uaPatterns 解析结果不对：%v", rules.UAPatterns)
	}
	if len(rules.BlockScanners) == 0 {
		t.Fatalf("blockScanners 解析结果不对：%v", rules.BlockScanners)
	}
	if rules.RefererAllow == nil {
		t.Fatal("refererAllow 不能是 nil（JSON 应为 []）")
	}
	if len(rules.RefererAllow) != 0 {
		t.Fatalf("未配置防盗链时 refererAllow 应为空，实际 %v", rules.RefererAllow)
	}
}

// TestParseP1RulesErrors 任何不可安全反解的内容都必须报错，不返回半份规则。
func TestParseP1RulesErrors(t *testing.T) {
	valid := rulesOptions()
	validMaps, err := RenderP1Maps(valid)
	if err != nil {
		t.Fatalf("渲染声明面失败：%v", err)
	}
	validServer, err := RenderP1Server(valid)
	if err != nil {
		t.Fatalf("渲染执行面失败：%v", err)
	}
	cases := []struct {
		name    string
		maps    string
		server  string
		wantSub string
	}{
		{
			name:    "声明面为空",
			maps:    "",
			server:  string(validServer),
			wantSub: "声明面解析失败",
		},
		{
			name:    "声明面 marker 缺失",
			maps:    "map $http_user_agent $" + P1UAMapTarget + " {\n    default 0;\n    ~*sqlmap 1;\n}\n",
			server:  string(validServer),
			wantSub: "首行不是",
		},
		{
			name:    "声明面出现非 canonical 指令",
			maps:    string(validMaps) + "include /etc/passwd;\n",
			server:  string(validServer),
			wantSub: "不是预期的 map 块起始",
		},
		{
			name:    "声明面条目缺分号",
			maps:    strings.Replace(string(validMaps), "~*sqlmap 1;", "~*sqlmap 1", 1),
			server:  string(validServer),
			wantSub: "不是 ~*<pattern> 1; 形式",
		},
		{
			name:    "声明面 pattern 不合 K-RE",
			maps:    strings.Replace(string(validMaps), "~*sqlmap 1;", "~*.*sqlmap 1;", 1),
			server:  string(validServer),
			wantSub: "不符合 K-RE",
		},
		{
			name:    "执行面为空",
			maps:    string(validMaps),
			server:  "",
			wantSub: "执行面解析失败",
		},
		{
			name:    "执行面返回码被改",
			maps:    string(validMaps),
			server:  strings.Replace(string(validServer), "return 403;", "return 500;", 1),
			wantSub: "返回语句必须是",
		},
		{
			name:    "执行面防盗链缺 invalid_referer 配对",
			maps:    string(validMaps),
			server:  strings.Replace(string(validServer), "if ($invalid_referer) {\n    return 403;\n}\n", "", 1),
			wantSub: "必须成对出现",
		},
		{
			name: "两文件规则不一致（执行面缺 UA if）",
			maps: string(validMaps),
			server: strings.Replace(string(validServer),
				"if ($"+P1UAMapTarget+") {\n    return 403;\n}\n", "", 1),
			wantSub: "两文件规则不一致",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := parseP1Rules([]byte(tc.maps), []byte(tc.server))
			if err == nil {
				t.Fatalf("应解析失败，实际得到 %+v", rules)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), tc.wantSub)
			}
			if len(rules.UAPatterns) != 0 || len(rules.BlockScanners) != 0 || len(rules.RefererAllow) != 0 {
				t.Fatalf("解析失败必须返回空规则，实际 %+v", rules)
			}
		})
	}
}

// TestP1StatusRulesAfterEnable 写入后 p1Status 的 rules 必须与入参逐字一致。
func TestP1StatusRulesAfterEnable(t *testing.T) {
	env := p1Env()
	fake := newFakeP1(env)
	runtime := p1Runtime(env, fake)
	options := rulesOptions()
	params := `{"uaPatterns":["sqlmap","^nikto"],"blockScanners":["/.git/","/wp-admin/"],"refererAllow":["example.com","*.example.com"],"confirm":true}`
	if _, perr := runtime.Call("waf.l7.p1Enable", json.RawMessage(params)); perr != nil {
		t.Fatalf("启用失败：%+v", perr)
	}
	raw, perr := runtime.Call("waf.l7.p1Status", json.RawMessage(`{}`))
	if perr != nil {
		t.Fatalf("status 不得返回协议错误：%+v", perr)
	}
	var result P1StatusResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("结果解码失败：%v", err)
	}
	if result.Pair != P1PairBoth || !result.Enabled {
		t.Fatalf("启用后 pair/enabled 不对：pair=%q enabled=%v", result.Pair, result.Enabled)
	}
	if result.RulesError != "" {
		t.Fatalf("canonical 落盘不应有 rules_error：%q", result.RulesError)
	}
	requireRulesEqual(t, "status-after-enable", P1Options{
		UAPatterns: result.Rules.UAPatterns, BlockScanners: result.Rules.BlockScanners, RefererAllow: result.Rules.RefererAllow,
	}, options)
	// 原始 JSON 必须带 rules 对象（UI 直接读 st.rules.uaPatterns）。
	for _, want := range []string{`"rules":{"uaPatterns":["sqlmap","^nikto"]`, `"blockScanners":["/.git/","/wp-admin/"]`, `"refererAllow":["example.com","*.example.com"]`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("status JSON 缺少 %s：%s", want, raw)
		}
	}
}

// TestP1StatusRulesWhenFilesMissingOrPartial 文件缺失 / 只有一份时 rules 为空数组且 pair 正确。
func TestP1StatusRulesWhenFilesMissingOrPartial(t *testing.T) {
	canonicalMaps := P1MapsMarker + "\nmap $http_user_agent $" + P1UAMapTarget + " {\n    default 0;\n    ~*sqlmap 1;\n}\n"
	canonicalServer := P1ServerMarker + "\nif ($" + P1UAMapTarget + ") {\n    return 403;\n}\n"
	cases := []struct {
		name     string
		prepare  func(env *fakeEnv)
		wantPair string
	}{
		{name: "两份都不存在", prepare: func(env *fakeEnv) {}, wantPair: P1PairNone},
		{name: "只有声明面", prepare: func(env *fakeEnv) { env.addFile(P1MapsPath, canonicalMaps) }, wantPair: P1PairDeclarationOnly},
		{name: "只有执行面", prepare: func(env *fakeEnv) { env.addFile(P1ServerPath, canonicalServer) }, wantPair: P1PairServerOnly},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := p1Env()
			fake := newFakeP1(env)
			tc.prepare(env)
			runtime := p1Runtime(env, fake)
			raw, perr := runtime.Call("waf.l7.p1Status", json.RawMessage(`{}`))
			if perr != nil {
				t.Fatalf("status 不得返回协议错误：%+v", perr)
			}
			var result P1StatusResult
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatalf("结果解码失败：%v", err)
			}
			if result.Pair != tc.wantPair {
				t.Fatalf("pair = %q，期望 %q", result.Pair, tc.wantPair)
			}
			if result.Rules.UAPatterns == nil || result.Rules.BlockScanners == nil || result.Rules.RefererAllow == nil {
				t.Fatalf("rules 三个列表必须是空数组而不是 null：%+v", result.Rules)
			}
			if len(result.Rules.UAPatterns) != 0 || len(result.Rules.BlockScanners) != 0 || len(result.Rules.RefererAllow) != 0 {
				t.Fatalf("文件不完整时 rules 必须为空：%+v", result.Rules)
			}
			if result.RulesError != "" {
				t.Fatalf("文件缺失不算解析失败，rules_error 应为空：%q", result.RulesError)
			}
			if !strings.Contains(string(raw), `"rules":{"uaPatterns":[],"blockScanners":[],"refererAllow":[]}`) {
				t.Fatalf("空 rules 必须是 [] 而不是 null：%s", raw)
			}
		})
	}
}

// TestP1StatusRulesParseFailureIsNotProtocolError 解析失败只降级 rules/rules_error，status 仍 200。
func TestP1StatusRulesParseFailureIsNotProtocolError(t *testing.T) {
	env := p1Env()
	fake := newFakeP1(env)
	runtime := p1Runtime(env, fake)
	mapsContent, err := RenderP1Maps(P1Options{UAPatterns: []string{"sqlmap"}})
	if err != nil {
		t.Fatalf("渲染声明面失败：%v", err)
	}
	env.addFile(P1MapsPath, string(mapsContent))
	// 执行面被手工改坏：返回码不是 canonical 的 403/444。
	env.addFile(P1ServerPath, P1ServerMarker+"\nif ($"+P1UAMapTarget+") {\n    return 500;\n}\n")
	raw, perr := runtime.Call("waf.l7.p1Status", json.RawMessage(`{}`))
	if perr != nil {
		t.Fatalf("解析失败不得变成协议错误：%+v", perr)
	}
	var result P1StatusResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("结果解码失败：%v", err)
	}
	if result.Pair != P1PairBoth {
		t.Fatalf("pair = %q，期望 both（文件都在）", result.Pair)
	}
	// enabled 的判据是四道门（marker / 唯一性 / 覆盖度），不因 rules 解析失败而改写；
	// 本用例只锁定「解析失败只降级 rules/rules_error」这一契约。
	if len(result.Rules.UAPatterns) != 0 || len(result.Rules.BlockScanners) != 0 || len(result.Rules.RefererAllow) != 0 {
		t.Fatalf("解析失败 rules 必须为空：%+v", result.Rules)
	}
	if !strings.Contains(result.RulesError, "执行面解析失败") {
		t.Fatalf("rules_error 应说明执行面解析失败：%q", result.RulesError)
	}
	if result.Summary == "" {
		t.Fatal("summary 不能为空")
	}
}

// TestP1StatusRulesWithoutChannel 规则来自磁盘：root 通道缺失时仍可回读（状态其余字段降级）。
func TestP1StatusRulesWithoutChannel(t *testing.T) {
	env := p1Env()
	mapsContent, err := RenderP1Maps(P1Options{UAPatterns: []string{"sqlmap"}})
	if err != nil {
		t.Fatalf("渲染声明面失败：%v", err)
	}
	serverContent, err := RenderP1Server(P1Options{UAPatterns: []string{"sqlmap"}})
	if err != nil {
		t.Fatalf("渲染执行面失败：%v", err)
	}
	env.addFile(P1MapsPath, string(mapsContent))
	env.addFile(P1ServerPath, string(serverContent))
	runtime := New(Options{Env: env.env()})
	raw, perr := runtime.Call("waf.l7.p1Status", json.RawMessage(`{}`))
	if perr != nil {
		t.Fatalf("缺通道时 status 不得返回协议错误：%+v", perr)
	}
	var result P1StatusResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("结果解码失败：%v", err)
	}
	if result.ErrorCode != CodeNeedRoot {
		t.Fatalf("缺通道应降级 E_NEED_ROOT，实际 %q", result.ErrorCode)
	}
	if len(result.Rules.UAPatterns) != 1 || result.Rules.UAPatterns[0] != "sqlmap" {
		t.Fatalf("规则是磁盘只读数据，缺通道也应回读：%+v", result.Rules)
	}
	if result.RulesError != "" {
		t.Fatalf("canonical 文件不应有 rules_error：%q", result.RulesError)
	}
}
