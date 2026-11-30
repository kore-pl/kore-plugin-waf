package wafop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// L7（CC 防护）后端：把全站 HTTP 请求限速写成一个 http 上下文的 nginx 片段
// `kore-waf-cc.conf`，经内核受控写类目 `nginx.waf.conf.d`（内容策略 `nginx.waf.v1`，
// ADR-0062）落盘；只写这一个文件，不碰 nft 数据面、不碰宿主其它 conf。
//
// 四道门（顺序不可换）：
//  1. 内容门：渲染器只产出策略允许的 3 条指令（纯文本，安全边界在写盘前）；
//  2. 语法门：nginx -t（root action）；失败按启用前内容回滚，不 reload；
//  3. 生效性门：nginx -T 的 dump 里必须出现本片段 marker（写了但没被 include 不算生效）；
//  4. reload：前三道全绿才执行一次 nginx -s reload；失败同样回滚。
//
// 失败可见：任一步失败都返回中文可读错误 + 失败步骤 + 是否回滚成功；不把「命令退出 0」
// 当成「防护已生效」（执行后仍以 -T marker 与实际片段回读为准）。

// 受控写类目 / 内容策略 / 文件名常量。
//
// 注意：`nginx.waf.conf.d` 与 `nginx.waf.v1` 的协议实现（pluginapi 类目表 + 校验器）
// 由 ADR-0062 定义，但本仓钉的 SDK v0.1.5 早于该常量发布（内核侧 tag 尚未切）。
// 因此这里**只作为字符串字面量**出现，不 import 未发布 SDK 符号（跨仓联调见验收报告）。
const (
	// L7ContentPolicy 是 file_write 的内容策略名（ADR-0062 §3.2）。
	L7ContentPolicy = "nginx.waf.v1"
	// L7PrefixClass 是受控写类目名（ADR-0062 §3.1，Dir=/etc/nginx/conf.d/）。
	L7PrefixClass = "nginx.waf.conf.d"
	// L7FragmentName 是唯一片段文件名（受控写强制 kore-<plugin>-*.conf）。
	L7FragmentName = "kore-waf-cc.conf"
	// L7FragmentPath 是类目固定目录 + 文件名（只读探测与错误提示用）。
	L7FragmentPath = "/etc/nginx/conf.d/" + L7FragmentName
	// L7Marker 是片段首行唯一标记；`nginx -T` 生效性门按它判定。
	L7Marker = "# kore-waf-cc v1"
	// L7ZoneName 是 limit_req_zone 名（策略要求 kore_waf_ 前缀）。
	L7ZoneName = "kore_waf_cc"
	// L7ZoneSize 是共享内存区大小（策略上限 16m；10m 足够全站 CC 计数）。
	L7ZoneSize = "10m"
	// L7DefaultStatus 是超限返回码缺省值（策略只允许 429 / 503）。
	L7DefaultStatus = 503
	// L7MinRate / L7MaxRate 是每秒请求数区间（ADR-0062 R-DIR-01）。
	L7MinRate = 1
	L7MaxRate = 1000
	// L7MaxBurst 是突发额度上限（0 表示不写 burst，即 nginx 缺省无突发）。
	L7MaxBurst = 1000
	// l7MaxFragmentBytes 是读取片段的自我保护上限（协议类目上限 32 KiB）。
	l7MaxFragmentBytes = 32 * 1024
)

// root action id。info.json 必须逐字一致；新增动作受协议 root_actions ≤16 条约束。
const (
	// ActionL7ConfWrite 是受控写片段（file_write / nginx.waf.conf.d）。
	ActionL7ConfWrite = "waf-conf-write"
	// ActionL7ConfDelete 是受控删片段（file_delete / nginx.waf.conf.d）。
	ActionL7ConfDelete = "waf-conf-delete"
	// ActionNginxTest 是 nginx -t（语法门）。
	ActionNginxTest = "nginx-test"
	// ActionNginxDump 是 nginx -T（生效性门的 dump）。
	ActionNginxDump = "nginx-dump"
	// ActionNginxReload 是 nginx -s reload（最后一步）。
	ActionNginxReload = "nginx-reload"
)

// L7Channel 是 L7 方法面的宿主通道：执行 nginx 动作 + 受控写 / 受控删。
//
// 零值字段表示该能力不可用（未接内核或测试未注入）；方法面按「缺哪个报哪个」降级，
// 不退化成插件进程自己 exec nginx（插件以 kore-waf 低权用户运行，nginx reload 必须
// 经内核 root-action 通道，ADR-0018）。
type L7Channel struct {
	// Run 执行固定 argv 的 nginx 动作（-t / -T / -s reload）。
	Run RootActionFunc
	// Write 经受控写类目落盘片段（file_write：单层文件名 + 正文）。
	Write func(actionID, name string, content []byte) error
	// Delete 经受控删除落盘片段（file_delete：单层文件名）。
	Delete func(actionID, name string) error
}

// L7Options 是渲染参数（显式结构，G-24：不用 map/any）。
type L7Options struct {
	// Rate 是每 IP 每秒请求数（1..1000）。
	Rate int `json:"rate"`
	// Burst 是突发额度（1..1000）；0 表示不写 burst。
	Burst int `json:"burst"`
	// Status 是超限返回码（429 / 503）。
	Status int `json:"status"`
}

// L7FragmentStatus 是片段本身的只读状态（存在性 / 摘要 / marker / 解析出的参数）。
type L7FragmentStatus struct {
	// Path 是类目固定目录下的片段绝对路径。
	Path string `json:"path"`
	// Exists 表示片段文件是否存在。
	Exists bool `json:"exists"`
	// Size 是片段字节数。
	Size int64 `json:"size"`
	// SHA256 是片段内容摘要（空表示未读到内容）。
	SHA256 string `json:"sha256,omitempty"`
	// MarkerPresent 表示片段首行 marker 是否存在。
	MarkerPresent bool `json:"marker_present"`
	// Rate / Burst / Status 是从片段内容解析出的参数（解析失败为 0）。
	Rate   int `json:"rate,omitempty"`
	Burst  int `json:"burst,omitempty"`
	Status int `json:"status,omitempty"`
}

// L7DumpStatus 是 `nginx -T` 生效性门的检查结果。
type L7DumpStatus struct {
	// Checked 表示是否真的执行过 nginx -T。
	Checked bool `json:"checked"`
	// OK 表示 nginx -T 退出码为 0（配置可解析）。
	OK bool `json:"ok"`
	// ContainsMarker 表示 dump 里出现了片段文件名 / marker。
	ContainsMarker bool `json:"contains_marker"`
	// Detail 是失败时的首行 stderr/stdout（可读归因）。
	Detail string `json:"detail,omitempty"`
}

// L7StatusResult 是 l7.status 的结果。
type L7StatusResult struct {
	// Available 表示宿主前置条件齐备（root-action 通道 + nginx 可执行文件）。
	Available bool `json:"available"`
	// Fragment 是片段只读状态。
	Fragment L7FragmentStatus `json:"fragment"`
	// Dump 是 nginx -T 生效性门结果。
	Dump L7DumpStatus `json:"dump"`
	// Enabled 表示「片段存在 + nginx -T 含 marker」同时成立（真正生效）。
	Enabled bool `json:"enabled"`
	// ErrorCode / Hint 是降级提示（不返回协议错误，UI 仍能展示原因与下一步）。
	ErrorCode string `json:"error_code,omitempty"`
	Hint      string `json:"hint,omitempty"`
	// RequiresRoot 表示该能力需要内核 root-action 通道。
	RequiresRoot bool `json:"requires_root"`
}

// L7Step 是一次 L7 操作中的一步（对用户可见，定位失败在哪一步）。
type L7Step struct {
	// Action 是 root action id 或受控写/删动作 id。
	Action string `json:"action"`
	// OK 表示这一步成功。
	OK bool `json:"ok"`
	// Detail 是这一步的可读说明（失败时为首行错误）。
	Detail string `json:"detail,omitempty"`
}

// L7ApplyResult 是 l7.enable / l7.disable 的结果。
type L7ApplyResult struct {
	// Applied 表示宿主状态已改变并已验证（enable / disable 成功）。
	Applied bool `json:"applied"`
	// Verified 表示执行后回读与生效性门均通过。
	Verified bool `json:"verified"`
	// Enabled 是操作后的启用状态。
	Enabled bool `json:"enabled"`
	// AlreadyDisabled 表示关闭时片段本就不存在（幂等成功，未执行任何提权动作）。
	AlreadyDisabled bool `json:"already_disabled,omitempty"`
	// Fragment 是操作后的片段状态。
	Fragment L7FragmentStatus `json:"fragment"`
	// Rate / Burst / Status 是本次渲染参数（关闭时为空）。
	Rate   int `json:"rate,omitempty"`
	Burst  int `json:"burst,omitempty"`
	Status int `json:"status,omitempty"`
	// Steps 是按执行顺序记录的步骤（含失败后的回滚步骤）。
	Steps []L7Step `json:"steps"`
	// RolledBack 表示失败后是否已回滚到操作前状态。
	RolledBack bool `json:"rolled_back,omitempty"`
}

// l7EnableParams 是 l7.enable 的入参。
type l7EnableParams struct {
	// Rate 是每 IP 每秒请求数（必填，1..1000）。
	Rate int `json:"rate"`
	// Burst 是突发额度（可选，1..1000；缺省 0 表示不写 burst）。
	Burst int `json:"burst"`
	// Status 是超限返回码（可选，429 / 503；缺省 503）。
	Status int `json:"status"`
	// Confirm 写宿主 nginx 配置必须显式确认。
	Confirm bool `json:"confirm"`
}

// l7DisableParams 是 l7.disable 的入参。
type l7DisableParams struct {
	// Confirm 删宿主 nginx 片段必须显式确认。
	Confirm bool `json:"confirm"`
}

// l7StatusParams 是 l7.status 的入参（当前无字段，显式空结构体便于未来扩展）。
type l7StatusParams struct{}

// RenderL7Fragment 渲染 `nginx.waf.v1` 允许的 CC 片段（唯一渲染入口）。
//
// 输出固定 4 行（1 行 marker 注释 + 3 条指令），指令数远小于策略上限 8；渲染前再做
// 一次参数校验（方法面已校验，这里是第二道，防止内部调用直接传入越界值）。
func RenderL7Fragment(options L7Options) ([]byte, error) {
	if options.Rate < L7MinRate || options.Rate > L7MaxRate {
		return nil, fmt.Errorf("rate 必须在 1–1000 之间（当前 %d）", options.Rate)
	}
	if options.Burst < 0 || options.Burst > L7MaxBurst {
		return nil, fmt.Errorf("burst 必须在 1–1000 之间，或省略表示不加突发（当前 %d）", options.Burst)
	}
	status := options.Status
	if status == 0 {
		status = L7DefaultStatus
	}
	if status != 429 && status != 503 {
		return nil, fmt.Errorf("status 只允许 429 或 503（当前 %d）", status)
	}
	var builder strings.Builder
	builder.WriteString(L7Marker + " - generated by kore-plugin-waf (nginx.waf.v1); do not edit\n")
	fmt.Fprintf(&builder, "limit_req_zone $binary_remote_addr zone=%s:%s rate=%dr/s;\n",
		L7ZoneName, L7ZoneSize, options.Rate)
	if options.Burst > 0 {
		fmt.Fprintf(&builder, "limit_req zone=%s burst=%d nodelay;\n", L7ZoneName, options.Burst)
	} else {
		fmt.Fprintf(&builder, "limit_req zone=%s;\n", L7ZoneName)
	}
	fmt.Fprintf(&builder, "limit_req_status %d;\n", status)
	return []byte(builder.String()), nil
}

// checkL7EnableParams 校验启用参数并归一缺省值；错误文案给「怎么改」。
func checkL7EnableParams(params l7EnableParams) (L7Options, *pluginapi.Error) {
	if params.Rate < L7MinRate || params.Rate > L7MaxRate {
		return L7Options{}, invalid("rate 是必填参数，应在 1–1000 之间（例：10 表示每个 IP 每秒最多 10 个请求）")
	}
	if params.Burst < 0 || params.Burst > L7MaxBurst {
		return L7Options{}, invalid("burst 应在 1–1000 之间，或省略表示不加突发额度（例：20）")
	}
	status := params.Status
	if status == 0 {
		status = L7DefaultStatus
	}
	if status != 429 && status != 503 {
		return L7Options{}, invalid("status 只允许 429 或 503（例：503 表示超限返回服务不可用）")
	}
	return L7Options{Rate: params.Rate, Burst: params.Burst, Status: status}, nil
}

// checkL7Confirm 校验写宿主动作的一次性确认；缺 confirm 不执行任何动作。
func checkL7Confirm(confirm bool, enable bool) *pluginapi.Error {
	if confirm {
		return nil
	}
	if enable {
		return unauthorized("启用 CC 防护会写入宿主 nginx 配置并 reload nginx",
			"请带 confirm=true 重试（例：{\"rate\":10,\"confirm\":true}）")
	}
	return unauthorized("关闭 CC 防护会删除宿主 nginx 片段并 reload nginx",
		"请带 confirm=true 重试（例：{\"confirm\":true}）")
}

// checkL7Channel 检查 L7 所需通道与 nginx 可执行文件；缺一项都给出可操作提示。
func (r *Runtime) checkL7Channel(needWrite bool) *pluginapi.Error {
	missing := make([]string, 0, 3)
	if r.l7.Run == nil {
		missing = append(missing, "执行 nginx -t / -T / -s reload")
	}
	if needWrite && r.l7.Write == nil {
		missing = append(missing, "受控写片段")
	}
	if needWrite && r.l7.Delete == nil {
		missing = append(missing, "受控删片段（回滚 / 关闭）")
	}
	if len(missing) > 0 {
		return needRoot("CC 防护需要 root-action 通道（缺少："+strings.Join(missing, "、")+"）",
			rootActionHint("nginx"))
	}
	if _, ok := r.env.LookPath("nginx"); !ok {
		return unsupported("未找到 nginx 可执行文件（例：Debian/Ubuntu 执行 apt install nginx；RHEL 执行 dnf install nginx）")
	}
	return nil
}

// callL7Status 汇总片段状态 + nginx -T 生效性门；通道缺失时返回结构化降级（不报错）。
func (r *Runtime) callL7Status(raw json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var params l7StatusParams
	if perr := decodeOptional(raw, &params); perr != nil {
		return nil, perr
	}
	result := r.l7Status()
	return encode(result)
}

// l7Status 组装状态结果；任何一步失败都只降级字段，不把只读查询变成协议错误。
func (r *Runtime) l7Status() L7StatusResult {
	result := L7StatusResult{RequiresRoot: true, Fragment: L7FragmentStatus{Path: L7FragmentPath}}
	_, fragment, err := loadL7Fragment(r.env)
	result.Fragment = fragment
	if err != nil {
		if isPermission(err) {
			result.Hint = "读取片段失败：权限不足；请确认内核以 root 运行且片段属主为 root:root（例：ls -l " + L7FragmentPath + "）"
		} else {
			result.Hint = "读取片段失败：" + err.Error()
		}
	}
	if r.l7.Run == nil {
		result.ErrorCode = CodeNeedRoot
		result.Hint = "缺少 root-action 通道，无法执行 nginx -T 判定是否真正生效；" + rootActionHint("nginx")
		return result
	}
	if _, ok := r.env.LookPath("nginx"); !ok {
		result.ErrorCode = pluginapi.E_UNSUPPORTED
		result.Hint = "未找到 nginx 可执行文件（例：Debian/Ubuntu 执行 apt install nginx）"
		return result
	}
	result.Available = true
	output, runErr := r.l7.Run(ActionNginxDump, nil)
	result.Dump.Checked = true
	if runErr != nil {
		result.Dump.Detail = trimLine([]byte(runErr.Error()), 300)
		result.ErrorCode = CodeNeedRoot
		result.Hint = "执行 nginx -T 失败；" + rootActionHint("nginx")
		return result
	}
	if output.ExitCode != 0 {
		result.Dump.Detail = firstLine(output.Stderr, output.Stdout)
		result.ErrorCode = pluginapi.E_UNSUPPORTED
		result.Hint = "nginx -T 未通过，防护不会生效；请先修正 nginx 配置（例：nginx -t 查看具体错误）"
		return result
	}
	result.Dump.OK = true
	result.Dump.ContainsMarker = strings.Contains(string(output.Stdout), "kore-waf-cc")
	result.Enabled = fragment.Exists && result.Dump.ContainsMarker
	switch {
	case !fragment.Exists:
		result.Hint = "CC 防护未启用：调用 l7.enable 写入 " + L7FragmentPath
	case !result.Dump.ContainsMarker:
		result.ErrorCode = pluginapi.E_UNSUPPORTED
		result.Hint = "片段已写入但 nginx -T 未包含它：宿主 /etc/nginx/conf.d 可能没有被 include 在 http 上下文（例：确认 nginx.conf 含 include /etc/nginx/conf.d/*.conf;）"
	default:
		result.Hint = "CC 防护已生效（全站、按客户端 IP 限速）"
	}
	return result
}

// loadL7Fragment 读取片段并解析摘要 / marker / 参数；不存在不是错误。
func loadL7Fragment(env Environment) ([]byte, L7FragmentStatus, error) {
	status := L7FragmentStatus{Path: L7FragmentPath}
	meta, err := env.Stat(L7FragmentPath)
	if err != nil {
		if isNotExist(err) {
			return nil, status, nil
		}
		return nil, status, err
	}
	if meta.IsDir {
		return nil, status, NewOpError(OpFailed, L7FragmentPath+" 是目录，不是片段文件")
	}
	if meta.Size > l7MaxFragmentBytes {
		return nil, status, NewOpError(OpFailed, fmt.Sprintf("%s 大小 %d 超过片段上限 %d",
			L7FragmentPath, meta.Size, l7MaxFragmentBytes))
	}
	content, err := env.ReadFile(L7FragmentPath)
	if err != nil {
		return nil, status, err
	}
	sum := sha256.Sum256(content)
	status.Exists = true
	status.Size = int64(len(content))
	status.SHA256 = hex.EncodeToString(sum[:])
	status.MarkerPresent = strings.Contains(string(content), L7Marker)
	parsed := parseL7Fragment(content)
	status.Rate, status.Burst, status.Status = parsed.Rate, parsed.Burst, parsed.Status
	return content, status, nil
}

// parseL7Fragment 从片段内容解析出 rate / burst / status（best-effort，供状态展示）。
//
// 只认本渲染器产出的形态；手改过的片段解析失败就返回 0，不猜测、不把解析值当事实。
func parseL7Fragment(content []byte) L7Options {
	var options L7Options
	for _, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "limit_req_zone "):
			if index := strings.Index(line, "rate="); index >= 0 {
				rateText := line[index+len("rate="):]
				rateText = strings.TrimSuffix(strings.TrimSuffix(rateText, ";"), "r/s")
				if rate, err := strconv.Atoi(rateText); err == nil {
					options.Rate = rate
				}
			}
		case strings.HasPrefix(line, "limit_req "):
			if index := strings.Index(line, "burst="); index >= 0 {
				burstText := line[index+len("burst="):]
				fields := strings.Fields(burstText)
				if len(fields) > 0 {
					if burst, err := strconv.Atoi(fields[0]); err == nil {
						options.Burst = burst
					}
				}
			}
		case strings.HasPrefix(line, "limit_req_status "):
			statusText := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "limit_req_status ")), ";")
			if status, err := strconv.Atoi(statusText); err == nil {
				options.Status = status
			}
		}
	}
	return options
}

// callL7Enable 启用 CC 防护：参数/确认 → 通道 → 写 → -t → -T → reload；失败回滚。
func (r *Runtime) callL7Enable(raw json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var params l7EnableParams
	if perr := decodeStrict(raw, &params); perr != nil {
		return nil, perr
	}
	options, perr := checkL7EnableParams(params)
	if perr != nil {
		return nil, perr
	}
	if perr := checkL7Confirm(params.Confirm, true); perr != nil {
		return nil, perr
	}
	if perr := r.checkL7Channel(true); perr != nil {
		return nil, perr
	}
	result, perr := r.enableL7(options)
	if perr != nil {
		return nil, perr
	}
	return encode(result)
}

// enableL7 执行启用流程；失败时返回的错误里带失败步骤与回滚结果。
func (r *Runtime) enableL7(options L7Options) (L7ApplyResult, *pluginapi.Error) {
	result := L7ApplyResult{
		Steps: []L7Step{}, Rate: options.Rate, Burst: options.Burst, Status: options.Status,
		Fragment: L7FragmentStatus{Path: L7FragmentPath},
	}
	previous, fragment, err := loadL7Fragment(r.env)
	if err != nil {
		return result, classify(err)
	}
	content, renderErr := RenderL7Fragment(options)
	if renderErr != nil {
		return result, invalid(renderErr.Error())
	}
	if err := r.l7.Write(ActionL7ConfWrite, L7FragmentName, content); err != nil {
		return result, classifyToggleChannel(err)
	}
	result.Steps = append(result.Steps, L7Step{
		Action: ActionL7ConfWrite, OK: true,
		Detail: fmt.Sprintf("已写入 %s（%d 字节，内容策略 %s）", L7FragmentPath, len(content), L7ContentPolicy),
	})

	// 语法门。
	output, runErr := r.runL7Action(ActionNginxTest)
	if runErr != nil || output.ExitCode != 0 {
		steps, rollbackErr := r.rollbackAfterEnable(previous, fragment.Exists)
		result.Steps = append(result.Steps, l7RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))
		result.Steps = append(result.Steps, steps...)
		result.RolledBack = rollbackErr == nil
		return result, l7Failure(pluginapi.E_UPSTREAM, "nginx -t 未通过，CC 防护未生效", output, runErr,
			"配置没有被 reload；请先按上面的 nginx 错误修正语法后重试", steps, rollbackErr)
	}
	result.Steps = append(result.Steps, l7RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))

	// 生效性门：写了不等于被 include。
	output, runErr = r.runL7Action(ActionNginxDump)
	if runErr != nil || output.ExitCode != 0 {
		steps, rollbackErr := r.rollbackAfterEnable(previous, fragment.Exists)
		result.Steps = append(result.Steps, l7RunStep(ActionNginxDump, output, runErr, "nginx -T 通过"))
		result.Steps = append(result.Steps, steps...)
		result.RolledBack = rollbackErr == nil
		return result, l7Failure(pluginapi.E_UPSTREAM, "nginx -T 未通过，无法确认 CC 防护是否生效", output, runErr,
			"配置没有被 reload；请先修正 nginx 配置后重试", steps, rollbackErr)
	}
	result.Steps = append(result.Steps, l7RunStep(ActionNginxDump, output, runErr, "nginx -T 通过"))
	if !strings.Contains(string(output.Stdout), "kore-waf-cc") {
		steps, rollbackErr := r.rollbackAfterEnable(previous, fragment.Exists)
		result.Steps = append(result.Steps, steps...)
		result.RolledBack = rollbackErr == nil
		return result, l7Failure(pluginapi.E_UNSUPPORTED,
			"片段已写入，但 nginx -T 的配置 dump 里没有 kore-waf-cc（写了但没生效）", output, runErr,
			"宿主 /etc/nginx/conf.d 可能没有被 include 在 http 上下文（例：确认 nginx.conf 含 include /etc/nginx/conf.d/*.conf;）",
			steps, rollbackErr)
	}

	// 前三道全绿后才 reload 一次。
	output, runErr = r.runL7Action(ActionNginxReload)
	if runErr != nil || output.ExitCode != 0 {
		steps, rollbackErr := r.rollbackAfterEnable(previous, fragment.Exists)
		result.Steps = append(result.Steps, l7RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))
		result.Steps = append(result.Steps, steps...)
		result.RolledBack = rollbackErr == nil
		return result, l7Failure(pluginapi.E_UPSTREAM, "nginx -s reload 失败，CC 防护未生效", output, runErr,
			"运行中的 nginx 仍是旧配置；片段已回滚，请修复后重试（例：systemctl status nginx 查看原因）", steps, rollbackErr)
	}
	result.Steps = append(result.Steps, l7RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))

	_, after, err := loadL7Fragment(r.env)
	if err != nil {
		return result, classify(err)
	}
	result.Fragment = after
	result.Applied = true
	result.Verified = true
	result.Enabled = true
	return result, nil
}

// callL7Disable 关闭 CC 防护：确认 → 通道 → 删 → -t → reload；失败回滚。
func (r *Runtime) callL7Disable(raw json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var params l7DisableParams
	if perr := decodeStrict(raw, &params); perr != nil {
		return nil, perr
	}
	if perr := checkL7Confirm(params.Confirm, false); perr != nil {
		return nil, perr
	}
	if perr := r.checkL7Channel(true); perr != nil {
		return nil, perr
	}
	result, perr := r.disableL7()
	if perr != nil {
		return nil, perr
	}
	return encode(result)
}

// disableL7 执行关闭流程；片段本就不存在时幂等成功且不执行任何提权动作。
func (r *Runtime) disableL7() (L7ApplyResult, *pluginapi.Error) {
	result := L7ApplyResult{Steps: []L7Step{}, Fragment: L7FragmentStatus{Path: L7FragmentPath}}
	previous, fragment, err := loadL7Fragment(r.env)
	if err != nil {
		return result, classify(err)
	}
	result.Fragment = fragment
	if !fragment.Exists {
		result.AlreadyDisabled = true
		result.Enabled = false
		result.Verified = true
		return result, nil
	}
	if err := r.l7.Delete(ActionL7ConfDelete, L7FragmentName); err != nil {
		if isChannelNotFound(err) {
			// 预读与删除之间被外部删掉：按「本就没有」幂等成功。
			result.AlreadyDisabled = true
			result.Fragment.Exists = false
			result.Verified = true
			return result, nil
		}
		return result, classifyToggleChannel(err)
	}
	result.Steps = append(result.Steps, L7Step{Action: ActionL7ConfDelete, OK: true,
		Detail: "已删除 " + L7FragmentPath + "（内核已先备份）"})

	output, runErr := r.runL7Action(ActionNginxTest)
	if runErr != nil || output.ExitCode != 0 {
		steps, rollbackErr := r.rollbackAfterDisable(previous)
		result.Steps = append(result.Steps, l7RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))
		result.Steps = append(result.Steps, steps...)
		result.RolledBack = rollbackErr == nil
		return result, l7Failure(pluginapi.E_UPSTREAM, "删除片段后 nginx -t 未通过", output, runErr,
			"配置没有被 reload；已尝试写回删除前的片段，请检查 nginx 配置后重试", steps, rollbackErr)
	}
	result.Steps = append(result.Steps, l7RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))

	output, runErr = r.runL7Action(ActionNginxReload)
	if runErr != nil || output.ExitCode != 0 {
		steps, rollbackErr := r.rollbackAfterDisable(previous)
		result.Steps = append(result.Steps, l7RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))
		result.Steps = append(result.Steps, steps...)
		result.RolledBack = rollbackErr == nil
		return result, l7Failure(pluginapi.E_UPSTREAM, "nginx -s reload 失败，CC 防护仍按旧配置运行", output, runErr,
			"运行中的 nginx 仍是旧配置；片段已写回，请修复后重试（例：systemctl status nginx）", steps, rollbackErr)
	}
	result.Steps = append(result.Steps, l7RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))

	_, after, err := loadL7Fragment(r.env)
	if err != nil {
		return result, classify(err)
	}
	result.Fragment = after
	result.Applied = true
	result.Verified = true
	result.Enabled = false
	return result, nil
}

// runL7Action 执行一次 nginx root action；通道缺失按 E_NEED_ROOT 结构化失败。
func (r *Runtime) runL7Action(action string) (RootActionOutput, error) {
	if r.l7.Run == nil {
		return RootActionOutput{}, &ChannelError{
			Code:    CodeNeedRoot,
			Message: "缺少 root-action 通道，无法执行 " + action,
			Hint:    rootActionHint("nginx"),
		}
	}
	return r.l7.Run(action, nil)
}

// l7RunStep 把一次 nginx 动作转成可读步骤（失败带首行错误）。
func l7RunStep(action string, output RootActionOutput, runErr error, successDetail string) L7Step {
	if runErr != nil {
		return L7Step{Action: action, OK: false, Detail: trimLine([]byte(runErr.Error()), 300)}
	}
	if output.ExitCode != 0 {
		return L7Step{Action: action, OK: false, Detail: firstLine(output.Stderr, output.Stdout)}
	}
	return L7Step{Action: action, OK: true, Detail: successDetail}
}

// rollbackAfterEnable 回滚到启用前状态：原来有片段就写回原文，原来没有就删除。
func (r *Runtime) rollbackAfterEnable(previous []byte, existed bool) ([]L7Step, error) {
	if existed {
		return r.writeBackL7(previous)
	}
	return r.deleteBackL7()
}

// rollbackAfterDisable 回滚关闭：把删除前的片段写回。
func (r *Runtime) rollbackAfterDisable(previous []byte) ([]L7Step, error) {
	return r.writeBackL7(previous)
}

// writeBackL7 经受控写写回操作前内容，并跑 nginx -t 确认回滚后仍合法。
func (r *Runtime) writeBackL7(previous []byte) ([]L7Step, error) {
	steps := make([]L7Step, 0, 2)
	if err := r.l7.Write(ActionL7ConfWrite, L7FragmentName, previous); err != nil {
		steps = append(steps, L7Step{Action: ActionL7ConfWrite, OK: false,
			Detail: "回滚写回失败：" + trimLine([]byte(err.Error()), 200)})
		return steps, err
	}
	steps = append(steps, L7Step{Action: ActionL7ConfWrite, OK: true, Detail: "已写回操作前的片段内容"})
	output, runErr := r.runL7Action(ActionNginxTest)
	step := l7RunStep(ActionNginxTest, output, runErr, "回滚后 nginx -t 通过")
	steps = append(steps, step)
	if !step.OK {
		return steps, errors.New("回滚后 nginx -t 仍未通过")
	}
	return steps, nil
}

// deleteBackL7 经受控删除删掉新写入的片段（启用前本不存在时用）。
func (r *Runtime) deleteBackL7() ([]L7Step, error) {
	steps := make([]L7Step, 0, 2)
	if err := r.l7.Delete(ActionL7ConfDelete, L7FragmentName); err != nil && !isChannelNotFound(err) {
		steps = append(steps, L7Step{Action: ActionL7ConfDelete, OK: false,
			Detail: "回滚删除失败：" + trimLine([]byte(err.Error()), 200)})
		return steps, err
	}
	steps = append(steps, L7Step{Action: ActionL7ConfDelete, OK: true, Detail: "已删除新写入的片段"})
	output, runErr := r.runL7Action(ActionNginxTest)
	step := l7RunStep(ActionNginxTest, output, runErr, "回滚后 nginx -t 通过")
	steps = append(steps, step)
	if !step.OK {
		return steps, errors.New("回滚后 nginx -t 仍未通过")
	}
	return steps, nil
}

// l7Failure 组装失败错误：中文可读 message + 结构化 detail（hint / 步骤 / 是否回滚）。
func l7Failure(code string, summary string, output RootActionOutput, runErr error, hint string,
	rollback []L7Step, rollbackErr error) *pluginapi.Error {
	detail := firstLine(output.Stderr, output.Stdout)
	if runErr != nil {
		detail = trimLine([]byte(runErr.Error()), 300)
	}
	if detail == "" {
		detail = "无 stderr 输出"
	}
	message := summary + "：" + detail
	detailHintText := hint
	rolledBack := rollbackErr == nil
	if rollbackErr != nil {
		detailHintText = "回滚未完成：" + rollbackErr.Error() +
			"；请用内核 changes.jsonl 里本次动作的备份恢复 " + L7FragmentPath
	}
	payload := struct {
		Hint       string   `json:"hint"`
		RolledBack bool     `json:"rolled_back"`
		Steps      []L7Step `json:"steps"`
	}{Hint: detailHintText, RolledBack: rolledBack, Steps: rollback}
	data, err := json.Marshal(payload)
	if err != nil {
		data = nil
	}
	return &pluginapi.Error{Code: code, Message: message, Detail: data}
}

// isChannelNotFound 报告内核受控删除的「目标不存在」（幂等路径，不是失败）。
func isChannelNotFound(err error) bool {
	var channel *ChannelError
	return errors.As(err, &channel) && channel.Code == pluginapi.E_NOTFOUND
}

// firstLine 取 stderr 优先的首个非空行，截断到 300 字符（错误提示用）。
func firstLine(primary, fallback []byte) string {
	for _, data := range [][]byte{primary, fallback} {
		line := trimLine(data, 300)
		if line != "" {
			return line
		}
	}
	return ""
}
