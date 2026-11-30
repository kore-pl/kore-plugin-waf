// Package boundary 是 waf 插件 production 判据①（边界用例）测试集：
// 四类边界 —— 异常输入（invalid input）/ 并发（concurrency）/
// 权限不足（permission）/ 资源耗尽（resource exhaustion）—— 各至少一例，
// 全部在 -race 下真跑，不使用 t.Skip 绕过。
//
// 诚实边界：本包所有宿主能力（文件系统、nft、root-action、Euid）均由
// 内存 mock 注入，不写真机；mock 只覆盖插件的参数校验与错误码路径，
// 不声称验证真实内核 nftables / 真实权限系统。
// 「故障 → 协议码」映射由 tests/fault 的四类故障注入用例覆盖。
package boundary

import (
	"encoding/json"
	"io/fs"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 内存布局：一个可被识别的 ModSecurity 安装 + 一个日志文件 + nft 空表。
const (
	confPath = "/etc/modsecurity/modsecurity.conf"
	modePath = "/etc/modsecurity/kore-mode.conf"
	rulesDir = "/usr/share/modsecurity-crs/rules"
	rulePath = rulesDir + "/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"
	logPath  = "/var/log/modsec_audit.log"
)

const ruleLine = `SecRule ARGS "@rx union" "id:942100,phase:2,deny"` + "\n"

const modsecLogLine = `[Wed Oct 11 14:32:00 2023] [error] [client 203.0.113.7] ModSecurity: Access denied with code 403 [id "942100"] [uri "/login"]` + "\n"

// nftEmptyTable 是 mock 的 `nft -j list ruleset` 输出：仅有 kore_waf 表，无规则/封禁。
const nftEmptyTable = `{"nftables":[{"table":{"family":"inet","name":"kore_waf"}}]}`

// ruleCommentPrefix 与 wafop 内部同名常量一致（nft 规则名写在 comment 里）。
const ruleCommentPrefix = "kore-rule-"

// newEnv 构造只读内存环境。oversizedRule=true 时把规则文件大小设为超限，
// 用于模拟「资源耗尽」边界（超大文件应被跳过，而不是整文件读进内存）。
// 所有闭包只读静态数据，可被多 goroutine 并发调用。
func newEnv(oversizedRule bool) wafop.Environment {
	sizes := map[string]int64{
		confPath: 32, modePath: 32, rulePath: 64, logPath: int64(len(modsecLogLine)),
	}
	if oversizedRule {
		sizes[rulePath] = wafop.MaxRuleFileBytes + 1
	}
	isDir := func(path string) bool { return path == "/etc/modsecurity" || path == rulesDir }
	return wafop.Environment{
		Stat: func(path string) (wafop.FileMeta, error) {
			if isDir(path) {
				return wafop.FileMeta{Path: path, IsDir: true}, nil
			}
			if size, ok := sizes[path]; ok {
				return wafop.FileMeta{Path: path, Size: size}, nil
			}
			return wafop.FileMeta{}, fs.ErrNotExist
		},
		ReadDir: func(dir string) ([]wafop.DirEntry, error) {
			switch dir {
			case "/etc/modsecurity":
				return []wafop.DirEntry{{Name: "modsecurity.conf"}, {Name: "kore-mode.conf"}}, nil
			case rulesDir:
				return []wafop.DirEntry{{Name: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"}}, nil
			}
			return nil, fs.ErrNotExist
		},
		ReadFile: func(path string) ([]byte, error) {
			switch path {
			case confPath, modePath:
				return []byte("SecRuleEngine On\n"), nil
			case rulePath:
				return []byte(ruleLine), nil
			case logPath:
				return []byte(modsecLogLine), nil
			}
			return nil, fs.ErrNotExist
		},
		Tail: func(path string, maxBytes int64) ([]byte, bool, error) {
			return []byte(modsecLogLine), false, nil
		},
		LookPath: func(name string) (string, bool) {
			switch name {
			case "dpkg-query":
				return "/usr/bin/dpkg-query", true
			case "nft":
				return "/usr/sbin/nft", true
			}
			// nginx 不在 PATH：跳过 nginx -V 证据，ModSecurity 由配置目录识别。
			return "", false
		},
		Run: func(name string, args ...string) (wafop.CommandResult, error) {
			if name == "dpkg-query" {
				return wafop.CommandResult{Stdout: []byte("3.0.12")}, nil
			}
			return wafop.CommandResult{}, nil
		},
		Euid: func() int { return 1000 },
		Now:  func() time.Time { return time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC) },
	}
}

// fakeRule 是 mock 链上的一条规则（含 nft handle 与 comment 名）。
type fakeRule struct {
	handle int
	name   string
}

// rootRecorder 是线程安全的 root-action mock：记录动作，并在内存里维护一个
// 极简的「链」快照，使 rule.add 的写后回读能自洽（不写真机 nft）。
// 它只模拟「通道存在且命令成功 + 规则可见」，不代表真机执行过 nft。
type rootRecorder struct {
	mu         sync.Mutex
	actions    []string
	rules      []fakeRule
	nextHandle int
}

func (r *rootRecorder) action() wafop.RootActionFunc {
	return func(action string, args []string) (wafop.RootActionOutput, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.actions = append(r.actions, action)
		switch action {
		case wafop.ActionNftAddRule:
			name := commentName(args)
			if name != "" && !hasRuleName(r.rules, name) {
				r.nextHandle++
				r.rules = append(r.rules, fakeRule{handle: r.nextHandle, name: name})
			}
		case wafop.ActionNftDeleteRule:
			if len(args) > 0 {
				rules := r.rules[:0]
				for _, rule := range r.rules {
					if strconv.Itoa(rule.handle) != args[0] {
						rules = append(rules, rule)
					}
				}
				r.rules = rules
			}
		case wafop.ActionNftFlush:
			r.rules = nil
		case wafop.ActionNftList:
			return wafop.RootActionOutput{Stdout: []byte(r.listTableJSON())}, nil
		}
		return wafop.RootActionOutput{ExitCode: 0}, nil
	}
}

// listTableJSON 生成带 table + 已登记规则的 nft -j 输出，供写后回读解析。
func (r *rootRecorder) listTableJSON() string {
	objects := []string{`{"table":{"family":"inet","name":"kore_waf"}}`}
	for _, rule := range r.rules {
		objects = append(objects, `{"rule":{"family":"inet","table":"kore_waf","chain":"input","handle":`+
			strconv.Itoa(rule.handle)+`,"comment":"`+ruleCommentPrefix+rule.name+
			`","expr":[{"drop":null}]}}`)
	}
	return `{"nftables":[` + strings.Join(objects, ",") + `]}`
}

func (r *rootRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.actions)
}

// countAction 统计指定动作发生次数，供幂等/拒绝路径断言。
func (r *rootRecorder) countAction(action string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, a := range r.actions {
		if a == action {
			n++
		}
	}
	return n
}

func commentName(tokens []string) string {
	for i, token := range tokens {
		if token == "comment" && i+1 < len(tokens) {
			return strings.TrimPrefix(tokens[i+1], ruleCommentPrefix)
		}
	}
	return ""
}

func hasRuleName(rules []fakeRule, name string) bool {
	for _, rule := range rules {
		if rule.name == name {
			return true
		}
	}
	return false
}

// newRuntime 构造接入 mock 的 Runtime；withRoot=false 用于权限边界（无通道）。
func newRuntime(oversizedRule, withRoot bool) (*wafop.Runtime, *rootRecorder) {
	recorder := &rootRecorder{}
	opts := wafop.Options{
		Env:      newEnv(oversizedRule),
		Settings: wafop.Settings{Engine: wafop.EngineModSecurity},
	}
	if withRoot {
		opts.RootAction = recorder.action()
	}
	return wafop.New(opts), recorder
}

// callOK 断言调用成功并返回非空结果。
func callOK(t *testing.T, rt *wafop.Runtime, method, params string) json.RawMessage {
	t.Helper()
	result, perr := rt.Call(method, []byte(params))
	if perr != nil {
		t.Fatalf("%s(%s) 意外返回错误: %v", method, params, perr)
	}
	if len(result) == 0 {
		t.Fatalf("%s(%s) 返回空结果", method, params)
	}
	return result
}

// callErr 断言调用 fail-closed：有协议错误、无结果体、错误字段完整。
func callErr(t *testing.T, rt *wafop.Runtime, method, params string) *pluginapi.Error {
	t.Helper()
	result, perr := rt.Call(method, []byte(params))
	if perr == nil {
		t.Fatalf("%s(%s) 期望错误却成功（结果=%s）", method, params, result)
	}
	if result != nil {
		t.Fatalf("%s(%s) 出错时不应带结果: %s", method, params, result)
	}
	if perr.Code == "" || perr.Message == "" {
		t.Fatalf("%s(%s) 错误字段不完整: %+v", method, params, perr)
	}
	return perr
}

// decodeResult 把方法结果解析到目标结构，供并发用例做字段完整性断言。
func decodeResult(raw json.RawMessage, v any) error {
	return json.Unmarshal(raw, v)
}

// assertHint 断言错误 detail.hint 含可操作提示（need_root 场景含 "kored"）。
func assertHint(t *testing.T, perr *pluginapi.Error, keyword string) {
	t.Helper()
	var detail struct {
		Hint string `json:"hint"`
	}
	if err := json.Unmarshal(perr.Detail, &detail); err != nil {
		t.Fatalf("detail 不是 JSON: %s（%v）", perr.Detail, err)
	}
	if !strings.Contains(detail.Hint, keyword) {
		t.Fatalf("detail.hint=%q 未含 %q（message=%q）", detail.Hint, keyword, perr.Message)
	}
}
