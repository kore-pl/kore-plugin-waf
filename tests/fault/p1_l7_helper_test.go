// P1（UA / 目录扫描 / 防盗链）与 L7（CC）故障注入的公共夹具。
//
// 与 helper_test.go 的 faultEnv 不同：那套环境是只读固定布局，只验证「单方法遇到
// 故障时错误码对不对」；这份环境是**有状态**的——受控写 / 删真实落在内存文件系统上，
// 因此「写两份片段 → 某道门失败 → 按操作前快照还原两文件」可以端到端断言，
// 而不是只看一个错误码。
package fault

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// p1FaultEnv 是 P1 / L7 的有状态宿主环境：内存文件系统 + 可注入的读取故障。
type p1FaultEnv struct {
	files    map[string][]byte
	lookPath map[string]string
	// statErrs / readErrs 按路径注入读取故障（模拟属主错误 / 权限不足 / IO 错误）。
	statErrs map[string]error
	readErrs map[string]error
}

// newP1FaultEnv 构造「装了 nginx」的空环境。
func newP1FaultEnv() *p1FaultEnv {
	return &p1FaultEnv{
		files:    map[string][]byte{},
		lookPath: map[string]string{"nginx": "/usr/sbin/nginx"},
		statErrs: map[string]error{},
		readErrs: map[string]error{},
	}
}

// setFile 写入文件（受控写的落盘效果）。
func (e *p1FaultEnv) setFile(filePath string, content []byte) {
	e.files[filePath] = append([]byte{}, content...)
}

// environment 返回接入类型环境的视图；所有字段都显式实现，测试不触碰真实宿主。
func (e *p1FaultEnv) environment() wafop.Environment {
	return wafop.Environment{
		Stat: func(filePath string) (wafop.FileMeta, error) {
			if err := e.statErrs[filePath]; err != nil {
				return wafop.FileMeta{}, err
			}
			if content, ok := e.files[filePath]; ok {
				return wafop.FileMeta{Path: filePath, Size: int64(len(content))}, nil
			}
			return wafop.FileMeta{}, fs.ErrNotExist
		},
		ReadDir: func(string) ([]wafop.DirEntry, error) { return nil, fs.ErrNotExist },
		ReadFile: func(filePath string) ([]byte, error) {
			if err := e.readErrs[filePath]; err != nil {
				return nil, err
			}
			content, ok := e.files[filePath]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return append([]byte{}, content...), nil
		},
		Tail: func(string, int64) ([]byte, bool, error) { return nil, false, fs.ErrNotExist },
		LookPath: func(name string) (string, bool) {
			command, ok := e.lookPath[name]
			return command, ok
		},
		Run:  func(string, ...string) (wafop.CommandResult, error) { return wafop.CommandResult{ExitCode: 127}, nil },
		Euid: func() int { return 1000 },
		Now:  func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
	}
}

// p1FaultChannel 是 P1 / L7 的宿主动作通道：nginx 动作按预设返回，受控写 / 删
// 真实改内存文件系统，因此「写盘 → 门失败 → 回滚」可以被逐调用断言。
type p1FaultChannel struct {
	env *p1FaultEnv
	// calls 按顺序记录 write:/delete:/run: 调用（断言门顺序与回滚顺序）。
	calls []string
	// writes 按顺序记录每次受控写的正文（断言回滚写回的是旧内容）。
	writes [][]byte
	// runErr 让所有 nginx 动作返回错误（模拟 runner 持续崩溃 / 通道断开）。
	runErr error
	// crashFirst 让指定动作第一次返回错误（模拟单次进程被杀，回滚复核仍可恢复）。
	crashFirst map[string]error
	// exitFor 让指定动作固定非 0 退出；failFirst 只失败第一次（回滚后的 -t 要能通过）。
	exitFor   map[string]int
	failFirst map[string]int
	stderrFor map[string]string
	// dump 是 nginx -T 的 stdout（第 3 道门据此判定 marker / 唯一性 / 覆盖度）。
	dump string
	// writeErrs 按动作 id 持续注入受控写失败；writeFirstErrs 只失败第一次（模拟瞬时
	// 故障，回滚写回仍可成功——「还原」语义只有在这种注入下才可观察）。
	writeErrs      map[string]error
	writeFirstErrs map[string]error
	deleteErrs     map[string]error
}

// newP1FaultChannel 构造接在 env 上的空通道：默认 nginx -T 输出「1 个 site server
// + 1 行 include + 两个唯一 map + 两 marker」的合法 dump。
func newP1FaultChannel(env *p1FaultEnv) *p1FaultChannel {
	return &p1FaultChannel{
		env:            env,
		crashFirst:     map[string]error{},
		exitFor:        map[string]int{},
		failFirst:      map[string]int{},
		stderrFor:      map[string]string{},
		writeErrs:      map[string]error{},
		writeFirstErrs: map[string]error{},
		deleteErrs:     map[string]error{},
		dump:           p1FaultDump(1, 1, 1, true, true),
	}
}

// channel 返回注入 Runtime 的宿主通道。
func (c *p1FaultChannel) channel() wafop.L7Channel {
	return wafop.L7Channel{
		Run: func(actionID string, _ []string) (wafop.RootActionOutput, error) {
			c.calls = append(c.calls, "run:"+actionID)
			if c.runErr != nil {
				return wafop.RootActionOutput{ExitCode: -1}, c.runErr
			}
			if err, ok := c.crashFirst[actionID]; ok {
				delete(c.crashFirst, actionID)
				return wafop.RootActionOutput{ExitCode: -1}, err
			}
			if code, ok := c.failFirst[actionID]; ok {
				delete(c.failFirst, actionID)
				return wafop.RootActionOutput{ExitCode: code, Stderr: []byte(c.stderrFor[actionID])}, nil
			}
			if code, ok := c.exitFor[actionID]; ok {
				return wafop.RootActionOutput{ExitCode: code, Stderr: []byte(c.stderrFor[actionID])}, nil
			}
			output := wafop.RootActionOutput{ExitCode: 0}
			if actionID == wafop.ActionNginxDump {
				output.Stdout = []byte(c.dump)
			}
			return output, nil
		},
		Write: func(actionID, name string, content []byte) error {
			c.calls = append(c.calls, "write:"+actionID+":"+name)
			c.writes = append(c.writes, append([]byte{}, content...))
			if err := c.writeErrs[actionID]; err != nil {
				return err
			}
			if err, ok := c.writeFirstErrs[actionID]; ok {
				delete(c.writeFirstErrs, actionID)
				return err
			}
			c.env.setFile("/etc/nginx/conf.d/"+name, content)
			return nil
		},
		Delete: func(actionID, name string) error {
			c.calls = append(c.calls, "delete:"+actionID+":"+name)
			if err := c.deleteErrs[actionID]; err != nil {
				return err
			}
			filePath := "/etc/nginx/conf.d/" + name
			if _, ok := c.env.files[filePath]; !ok {
				return &wafop.ChannelError{Code: pluginapi.E_NOTFOUND, Message: "片段不存在"}
			}
			delete(c.env.files, filePath)
			return nil
		},
	}
}

// newP1FaultRuntime 组装带 P1 / L7 通道的 Runtime。
func newP1FaultRuntime(env *p1FaultEnv, channel *p1FaultChannel) *wafop.Runtime {
	return wafop.New(wafop.Options{Env: env.environment(), L7: channel.channel()})
}

// p1FaultDump 构造 `nginx -T` 的 dump：sites 个 site server 块（前 includes 个带
// 固定 include 行）、incSections 段执行面、两个 map 定义；marker 决定两份片段是否
// 出现在 dump 里。includes 必须 ≤ sites——真实 dump 的 include 行只会在 server 块内。
func p1FaultDump(sites, includes, incSections int, mapsMarker, serverMarker bool) string {
	if includes > sites {
		panic("p1FaultDump: includes 不能大于 sites")
	}
	var builder strings.Builder
	builder.WriteString("# configuration file /etc/nginx/nginx.conf:\nhttp {\n}\n")
	builder.WriteString("# configuration file " + wafop.P1MapsPath + ":\n")
	if mapsMarker {
		builder.WriteString(wafop.P1MapsMarker + " - generated by kore-plugin-waf (nginx.waf.v2); do not edit\n")
	}
	builder.WriteString("map $http_user_agent $" + wafop.P1UAMapTarget + " {\n    default 0;\n    ~*sqlmap 1;\n}\n")
	builder.WriteString("map $request_uri $" + wafop.P1ScanMapTarget + " {\n    default 0;\n    ~*^/\\.git/ 1;\n}\n")
	if sites > 0 {
		builder.WriteString("# configuration file /etc/nginx/conf.d/kore-site-example.com.conf:\n")
		for index := 0; index < sites; index++ {
			builder.WriteString("server {\n    listen 80;\n    server_name example.com;\n")
			if index < includes {
				builder.WriteString("    include " + wafop.P1IncludeGlob + ";\n")
			}
			builder.WriteString("}\n")
		}
	}
	for index := 0; index < incSections; index++ {
		builder.WriteString("# configuration file " + wafop.P1ServerPath + ":\n")
		if serverMarker {
			builder.WriteString(wafop.P1ServerMarker + " - generated by kore-plugin-waf (nginx.waf.server.v1); do not edit\n")
		}
		builder.WriteString("if ($" + wafop.P1UAMapTarget + ") {\n    return 403;\n}\n")
	}
	return builder.String()
}

// l7FaultDump 构造含 CC 片段的 `nginx -T` 输出（生效性门只查 kore-waf-cc）。
func l7FaultDump() string {
	return "# configuration file " + wafop.L7FragmentPath + ":\n" +
		wafop.L7Marker + " - generated by kore-plugin-waf (nginx.waf.v1); do not edit\n" +
		"limit_req zone=" + wafop.L7ZoneName + " burst=20 nodelay;\n"
}

// p1OldFragments 渲染一对 canonical 旧片段（启用前基线，用于断言「逐字还原」）。
func p1OldFragments(t *testing.T) ([]byte, []byte) {
	t.Helper()
	options := wafop.P1Options{UAPatterns: []string{"nikto"}}
	maps, err := wafop.RenderP1Maps(options)
	if err != nil {
		t.Fatalf("渲染旧声明面失败：%v", err)
	}
	server, err := wafop.RenderP1Server(options)
	if err != nil {
		t.Fatalf("渲染旧执行面失败：%v", err)
	}
	return maps, server
}

// decodeP1Status 解码 P1 只读状态结果；status 必须 200（返回结果体）。
func decodeP1Status(t *testing.T, raw json.RawMessage) wafop.P1StatusResult {
	t.Helper()
	if len(raw) == 0 {
		t.Fatal("status 成功时结果体不能为空")
	}
	var result wafop.P1StatusResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("status 结果解码失败：%v（%s）", err, raw)
	}
	if result.Summary == "" {
		t.Fatal("status 必须给出可读 summary（降级也要能解释原因）")
	}
	return result
}

// unmarshalResult 是成功结果解码的薄封装。
func unmarshalResult(raw json.RawMessage, target any) error {
	return json.Unmarshal(raw, target)
}

// p1FailureDetail 是 P1 失败错误体里的结构化三字段（ADR-0068 §3.10）。
type p1FailureDetail struct {
	Reverted    bool             `json:"reverted"`
	ConfigValid bool             `json:"config_valid"`
	Verified    bool             `json:"verified"`
	Pair        string           `json:"pair"`
	Coverage    wafop.P1Coverage `json:"coverage"`
	Steps       []wafop.P1Step   `json:"steps"`
}

// decodeP1Failure 解码 P1 失败错误体；错误体缺失或不完整直接失败。
func decodeP1Failure(t *testing.T, perr *pluginapi.Error) p1FailureDetail {
	t.Helper()
	if perr == nil {
		t.Fatal("期望协议错误，实际成功")
	}
	var detail p1FailureDetail
	if err := json.Unmarshal(perr.Detail, &detail); err != nil {
		t.Fatalf("失败 detail 解码失败：%v（%s）", err, perr.Detail)
	}
	if len(detail.Steps) == 0 {
		t.Fatal("失败 detail 必须带步骤，实际为空")
	}
	return detail
}

// requireReloadCount 断言 reload 尝试次数（失败路径不允许成功后再次 reload）。
func requireReloadCount(t *testing.T, channel *p1FaultChannel, want int) {
	t.Helper()
	count := 0
	for _, call := range channel.calls {
		if call == "run:"+wafop.ActionNginxReload {
			count++
		}
	}
	if count != want {
		t.Fatalf("reload 尝试次数 = %d，期望 %d：%v", count, want, channel.calls)
	}
}

// requireCallTail 断言调用序列以给定子序列结尾（回滚动作必须落在最后）。
func requireCallTail(t *testing.T, calls, want []string) {
	t.Helper()
	if len(calls) < len(want) {
		t.Fatalf("调用序列过短：期望以 %v 结尾，实际 %v", want, calls)
	}
	tail := calls[len(calls)-len(want):]
	for index := range want {
		if tail[index] != want[index] {
			t.Fatalf("调用序列结尾不匹配：期望 %v，实际 %v", want, calls)
		}
	}
}

// requireFileContent 断言文件存在且内容逐字等于期望。
func requireFileContent(t *testing.T, env *p1FaultEnv, filePath string, want []byte) {
	t.Helper()
	content, ok := env.files[filePath]
	if !ok {
		t.Fatalf("文件 %s 不存在（期望还原为操作前内容）", filePath)
	}
	if string(content) != string(want) {
		t.Fatalf("文件 %s 未还原：\nwant:\n%s\ngot:\n%s", filePath, want, content)
	}
}
