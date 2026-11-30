package wafop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// P1（UA 黑名单 / 目录扫描 / 防盗链）方法面：p1Status / p1Enable / p1Disable。
//
// 与 P0 的 L7（CC 限速）不同，P1 是**两文件事务**（ADR-0068 §3.10）：
//   - 声明面 kore-waf-p1-maps.conf（http 上下文，内容策略 nginx.waf.v2）：map 把
//     UA / request_uri 折叠成 0/1；
//   - 执行面 kore-waf-p1-server.inc（server 上下文，内容策略 nginx.waf.server.v1）：
//     valid_referers + if ($布尔) { return 403|444; }，由 site 在每个 server{} 内固定
//     include（ADR-0068 §3.2）。
//
// 四道门（顺序不可省，ADR-0068 §3.9）：
//  1. 内容门：渲染器只产出内容策略允许的 canonical 文本，非法参数在写盘前拒绝；
//  2. 语法门：两文件写完后 nginx -t exit 0；
//  3. 生效性 + 唯一性 + 覆盖度门：nginx -T 里两个 marker 都在；每个 $kore_waf_* 的
//     map 定义恰好 1 次；执行面 .inc 的 dump 段数 == site vhost 的 server{} 块数；
//  4. 重载门：前三道全绿后才 nginx -s reload。
//
// 任一门失败：按「执行面 → 声明面」逆序还原两文件 → 再 nginx -t → **不 reload**；
// 结果用 reverted / config_valid / verified 三个字段分别报告（不再用一个
// rolled_back 混表「回滚动作是否完成」与「回滚后配置是否合法」，ADR-0068 §3.10）。

// P1 的四个受控文件动作 id。info.json 必须逐字一致；新增动作受协议 root_actions
// 上限约束（ADR-0068 lead 裁决把上限 16→20，见内核卡 rootcap-20）。
const (
	// ActionP1MapsWrite 写入声明面（file_write / nginx.waf.p1.d）。
	ActionP1MapsWrite = "waf-p1-maps-write"
	// ActionP1MapsDelete 删除声明面（file_delete / nginx.waf.p1.d）。
	ActionP1MapsDelete = "waf-p1-maps-delete"
	// ActionP1ServerWrite 写入执行面（file_write / nginx.waf.server.d）。
	ActionP1ServerWrite = "waf-p1-server-write"
	// ActionP1ServerDelete 删除执行面（file_delete / nginx.waf.server.d）。
	ActionP1ServerDelete = "waf-p1-server-delete"
)

// pair 取值（p1Status 的声明面 / 执行面配对状态）。
const (
	// P1PairBoth 两份片段都在。
	P1PairBoth = "both"
	// P1PairDeclarationOnly 只有声明面（惰性：map 已定义但没有 if 消费，流量不变）。
	P1PairDeclarationOnly = "declaration_only"
	// P1PairServerOnly 只有执行面（显式坏：server 引用未定义变量，nginx -t 会失败）。
	P1PairServerOnly = "server_only"
	// P1PairNone 两份片段都不存在。
	P1PairNone = "none"
)

// P1FragmentStatus 是单份片段的只读状态。
type P1FragmentStatus struct {
	// Path 是类目固定目录下的片段绝对路径。
	Path string `json:"path"`
	// Exists 表示片段文件是否存在。
	Exists bool `json:"exists"`
	// Size 是片段字节数。
	Size int64 `json:"size"`
	// SHA256 是片段内容摘要（空表示未读到内容）。
	SHA256 string `json:"sha256,omitempty"`
	// MarkerPresent 表示片段内容里是否存在本文件的首行 marker。
	MarkerPresent bool `json:"marker_present"`
}

// P1MarkerStatus 是 `nginx -T` dump 里两个 marker 的命中情况（生效性门判据）。
type P1MarkerStatus struct {
	// Maps 表示 dump 中声明面文件段含 marker。
	Maps bool `json:"maps"`
	// Server 表示 dump 中执行面文件段含 marker。
	Server bool `json:"server"`
}

// P1Coverage 是覆盖度（期望 = site vhost 的 server{} 块数，实际 = 这些 vhost 段内
// 固定 include 行数）。
type P1Coverage struct {
	Expected int `json:"expected"`
	Actual   int `json:"actual"`
	// IncSections 是执行面 .inc 在 nginx -T 中出现的文件段数，仅作辅助排障字段：
	// nginx 对同一被 include 文件只输出一段，段数不等于 include 次数（task-63 真机事实）。
	IncSections int  `json:"inc_sections"`
	Matched     bool `json:"matched"`
}

// P1Rules 是 l7.p1Status 回传的已落盘规则快照（纯只读解析，不查进程内缓存）。
//
// 三个列表与 p1Enable 入参同形：按落盘顺序逐字回读（UA pattern 原样、目录扫描前缀
// 已从转义 pattern 反解、防盗链域名原样）。只有两份片段都存在且都能按 canonical 形状
// 反解时才有值；否则三个列表为空数组，原因写进 P1StatusResult.RulesError。
type P1Rules struct {
	// UAPatterns 是 UA 黑名单 pattern（与入参 uaPatterns 逐字一致）。
	UAPatterns []string `json:"uaPatterns"`
	// BlockScanners 是目录扫描 URI 前缀（与入参 blockScanners 逐字一致）。
	BlockScanners []string `json:"blockScanners"`
	// RefererAllow 是防盗链允许域名（与入参 refererAllow 逐字一致）。
	RefererAllow []string `json:"refererAllow"`
}

// emptyP1Rules 返回三个空数组（JSON 里是 [] 而不是 null，UI 可无条件遍历）。
func emptyP1Rules() P1Rules {
	return P1Rules{
		UAPatterns:    []string{},
		BlockScanners: []string{},
		RefererAllow:  []string{},
	}
}

// P1StatusResult 是 l7.p1Status 的结果。
type P1StatusResult struct {
	// Available 表示宿主前置条件齐备（root-action 通道 + nginx 可执行文件）。
	Available bool `json:"available"`
	// Pair 是两文件配对状态：both / declaration_only / server_only / none。
	Pair string `json:"pair"`
	// Enabled 表示「两份片段都在 + 两 marker 均生效 + map 唯一 + 覆盖度完整」同时成立。
	Enabled bool `json:"enabled"`
	// Maps / Server 是两份片段的只读状态（存在性 / 大小 / sha256 / marker）。
	Maps   P1FragmentStatus `json:"maps"`
	Server P1FragmentStatus `json:"server"`
	// Marker 是 dump 中两个 marker 的命中情况。
	Marker P1MarkerStatus `json:"marker"`
	// Coverage 是覆盖度明细。
	Coverage P1Coverage `json:"coverage"`
	// Rules 是已落盘规则的只读快照（供 UI 回填表单）；文件缺失或解析失败时为空数组。
	Rules P1Rules `json:"rules"`
	// RulesError 是规则解析失败的原因（读取失败 / 文件被手工改动到不可反解 / 两文件不一致）。
	// 只读查询不因此返回协议错误：status 仍 200，只有 rules 为空。
	RulesError string `json:"rules_error,omitempty"`
	// ConfigValid 表示 nginx -T 通过（配置可解析且 dump 可读）。
	ConfigValid bool `json:"config_valid"`
	// Summary 是一句话结论（给 UI 直接展示）。
	Summary string `json:"summary"`
	// ErrorCode / Hint 是降级提示（只读查询不返回协议错误，UI 仍能展示原因与下一步）。
	ErrorCode string `json:"error_code,omitempty"`
	Hint      string `json:"hint,omitempty"`
	// RequiresRoot 表示该能力需要内核 root-action 通道。
	RequiresRoot bool `json:"requires_root"`
}

// P1Step 是一次 P1 操作中的一步（对用户可见，定位失败在哪一步）。
type P1Step struct {
	// Action 是 root action id 或受控写 / 删动作 id。
	Action string `json:"action"`
	// OK 表示这一步成功。
	OK bool `json:"ok"`
	// Detail 是这一步的可读说明（失败时为首行错误）。
	Detail string `json:"detail,omitempty"`
}

// P1ApplyResult 是 l7.p1Enable / l7.p1Disable 的结果。
//
// 三字段分开（ADR-0068 §3.10）：
//   - Reverted：回滚动作是否完成（成功路径无回滚，记 false；失败路径按实际还原结果）；
//   - ConfigValid：回滚后（或成功后）nginx -t 是否通过；
//   - Verified：四道门是否全绿（成功 = true，失败 = false）。
type P1ApplyResult struct {
	// Applied 表示宿主状态已改变（enable 写入 / disable 删除）。
	Applied bool `json:"applied"`
	// Enabled 是操作后的启用状态。
	Enabled bool `json:"enabled"`
	// Verified 表示四道门全绿。
	Verified bool `json:"verified"`
	// Reverted 表示失败后两文件已还原到操作前状态（成功路径无回滚，记 false）。
	Reverted bool `json:"reverted"`
	// ConfigValid 表示回滚后（或成功后）nginx -t 通过。
	ConfigValid bool `json:"config_valid"`
	// AlreadyDisabled 表示关闭时两文件本就不存在（幂等成功，未执行任何提权动作）。
	AlreadyDisabled bool `json:"already_disabled,omitempty"`
	// Pair 是操作后的两文件配对状态。
	Pair string `json:"pair"`
	// Maps / Server 是操作后的两文件只读状态。
	Maps   P1FragmentStatus `json:"maps"`
	Server P1FragmentStatus `json:"server"`
	// Coverage 是本次第 3 道门算出的覆盖度（解析到 dump 即有值）。
	Coverage P1Coverage `json:"coverage"`
	// Steps 是按执行顺序记录的步骤（含失败后的回滚步骤）。
	Steps []P1Step `json:"steps"`
}

// p1EnableParams 是 l7.p1Enable 的入参。
type p1EnableParams struct {
	// UAPatterns 是 UA 黑名单 pattern（K-RE）。
	UAPatterns []string `json:"uaPatterns"`
	// BlockScanners 是目录扫描 URI 前缀（如 /.git/）。
	BlockScanners []string `json:"blockScanners"`
	// RefererAllow 是防盗链允许的 Referer 域名。
	RefererAllow []string `json:"refererAllow"`
	// Confirm 写宿主 nginx 配置必须显式确认。
	Confirm bool `json:"confirm"`
}

// p1DisableParams 是 l7.p1Disable 的入参。
type p1DisableParams struct {
	// Confirm 删宿主 nginx 片段必须显式确认。
	Confirm bool `json:"confirm"`
}

// p1StatusParams 是 l7.p1Status 的入参（当前无字段，显式空结构体便于未来扩展）。
type p1StatusParams struct{}

// p1FileState 是操作前的片段快照（enable 的回滚基线）。
type p1FileState struct {
	// Path 是片段绝对路径（回滚时探测「是否真的落过盘」，P2-4）。
	Path    string
	Content []byte
	Exists  bool
}

// callP1Status 汇总两文件状态 + dump 判据；通道缺失时返回结构化降级（不报错）。
func (r *Runtime) callP1Status(raw json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var params p1StatusParams
	if perr := decodeOptional(raw, &params); perr != nil {
		return nil, perr
	}
	result := r.p1Status()
	return encode(result)
}

// callP1Enable 启用 P1：参数/确认 → 通道 → 两文件事务 + 四道门；失败回滚。
func (r *Runtime) callP1Enable(raw json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var params p1EnableParams
	if perr := decodeStrict(raw, &params); perr != nil {
		return nil, perr
	}
	options := P1Options{UAPatterns: params.UAPatterns, BlockScanners: params.BlockScanners, RefererAllow: params.RefererAllow}
	if perr := checkP1Options(options); perr != nil {
		return nil, perr
	}
	if perr := checkP1Confirm(params.Confirm, true); perr != nil {
		return nil, perr
	}
	if perr := r.checkP1Channel(true); perr != nil {
		return nil, perr
	}
	result, perr := r.enableP1(options)
	if perr != nil {
		return nil, perr
	}
	return encode(result)
}

// callP1Disable 关闭 P1：确认 → 通道 → 删两文件（先执行面后声明面）→ -t → -T → reload。
func (r *Runtime) callP1Disable(raw json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var params p1DisableParams
	if perr := decodeStrict(raw, &params); perr != nil {
		return nil, perr
	}
	if perr := checkP1Confirm(params.Confirm, false); perr != nil {
		return nil, perr
	}
	if perr := r.checkP1Channel(true); perr != nil {
		return nil, perr
	}
	result, perr := r.disableP1()
	if perr != nil {
		return nil, perr
	}
	return encode(result)
}

// checkP1Options 做写盘前的参数校验（第 1 道门的插件侧提前量）。
//
// 渲染器的校验是内容策略的严格子集：这里通过后渲染出的文本必然符合
// nginx.waf.v2 / nginx.waf.server.v1 的 canonical 形状；内核受控写仍会再校验一次。
func checkP1Options(options P1Options) *pluginapi.Error {
	if _, err := RenderP1Maps(options); err != nil {
		return invalid("P1 参数非法：" + err.Error())
	}
	if _, err := RenderP1Server(options); err != nil {
		return invalid("P1 参数非法：" + err.Error())
	}
	return nil
}

// checkP1Confirm 校验写宿主动作的一次性确认；缺 confirm 不执行任何动作。
func checkP1Confirm(confirm bool, enable bool) *pluginapi.Error {
	if confirm {
		return nil
	}
	if enable {
		return unauthorized("启用 P1 防护会写入两份宿主 nginx 配置并 reload nginx",
			"请带 confirm=true 重试（例：{\"uaPatterns\":[\"sqlmap\"],\"confirm\":true}）")
	}
	return unauthorized("关闭 P1 防护会删除两份宿主 nginx 配置并 reload nginx",
		"请带 confirm=true 重试（例：{\"confirm\":true}）")
}

// checkP1Channel 检查 P1 所需通道与 nginx 可执行文件；缺一项都给出可操作提示。
func (r *Runtime) checkP1Channel(needWrite bool) *pluginapi.Error {
	missing := make([]string, 0, 3)
	if r.l7.Run == nil {
		missing = append(missing, "执行 nginx -t / -T / -s reload")
	}
	if needWrite && r.l7.Write == nil {
		missing = append(missing, "受控写 P1 片段")
	}
	if needWrite && r.l7.Delete == nil {
		missing = append(missing, "受控删 P1 片段（回滚 / 关闭）")
	}
	if len(missing) > 0 {
		return needRoot("P1 防护需要 root-action 通道（缺少："+strings.Join(missing, "、")+"）",
			rootActionHint("nginx"))
	}
	if _, ok := r.env.LookPath("nginx"); !ok {
		return unsupported("未找到 nginx 可执行文件（例：Debian/Ubuntu 执行 apt install nginx；RHEL 执行 dnf install nginx）")
	}
	return nil
}

// p1Status 组装状态结果；任何一步失败都只降级字段，不把只读查询变成协议错误。
func (r *Runtime) p1Status() P1StatusResult {
	result := P1StatusResult{
		RequiresRoot: true,
		Pair:         P1PairNone,
		Maps:         P1FragmentStatus{Path: P1MapsPath},
		Server:       P1FragmentStatus{Path: P1ServerPath},
		Summary:      "P1 状态未知",
		Rules:        emptyP1Rules(),
	}
	mapsState, mapsStatus, mapsErr := loadP1Fragment(r.env, P1MapsPath, P1MapsMarker)
	result.Maps = mapsStatus
	serverState, serverStatus, serverErr := loadP1Fragment(r.env, P1ServerPath, P1ServerMarker)
	result.Server = serverStatus
	result.Pair = p1Pair(mapsStatus.Exists, serverStatus.Exists)
	result.Rules, result.RulesError = p1StatusRules(mapsState, serverState, mapsErr, serverErr)
	if mapsErr != nil {
		result.Hint = "读取声明面失败：" + p1ErrText(mapsErr) + "；请确认内核以 root 运行且片段属主为 root:root（例：ls -l " + P1MapsPath + "）"
	}
	if serverErr != nil {
		result.Hint = "读取执行面失败：" + p1ErrText(serverErr) + "；请确认内核以 root 运行且片段属主为 root:root（例：ls -l " + P1ServerPath + "）"
	}
	if r.l7.Run == nil {
		result.ErrorCode = CodeNeedRoot
		result.Summary = "P1 状态未检测：缺少 root-action 通道"
		result.Hint = "缺少 root-action 通道，无法执行 nginx -T 判定是否真正生效；" + rootActionHint("nginx")
		return result
	}
	if _, ok := r.env.LookPath("nginx"); !ok {
		result.ErrorCode = pluginapi.E_UNSUPPORTED
		result.Summary = "P1 状态未检测：宿主机未安装 nginx"
		result.Hint = "未找到 nginx 可执行文件（例：Debian/Ubuntu 执行 apt install nginx）"
		return result
	}
	result.Available = true
	output, runErr := r.runL7Action(ActionNginxDump)
	if runErr != nil {
		result.ErrorCode = CodeNeedRoot
		result.Summary = "P1 状态未检测：nginx -T 无法执行"
		result.Hint = "执行 nginx -T 失败；" + rootActionHint("nginx")
		return result
	}
	info := parseP1Dump(string(output.Stdout))
	result.Marker = P1MarkerStatus{Maps: info.MapsMarker, Server: info.ServerMarker}
	result.Coverage = p1Coverage(info)
	uniqueOK := p1CheckDumpUnique(info, nil) == nil
	if !uniqueOK {
		// P2-1：只读状态也要给协议错误码，UI 才能按 E_CONFLICT 渲染「map 变量冲突」，
		// 而不是只能从 summary 文本里猜。只读查询本身仍返回 200，不升级成协议错误。
		result.ErrorCode = pluginapi.E_CONFLICT
	}
	if output.ExitCode != 0 {
		// P2-3：与 p1Enable 第 2 道门（nginx -t exit≠0 → E_UPSTREAM）使用同一错误码，
		// 让调用方把「宿主配置本身坏了」和「site 未升级」区分开（后者是 E_UNSUPPORTED）。
		result.ErrorCode = pluginapi.E_UPSTREAM
		result.Summary = "P1 状态未检测：nginx -T 未通过（与 p1Enable 第 2 道门同判据：配置本身不合法）"
		result.Hint = "nginx -T 未通过，防护不会生效；请先修正 nginx 配置（例：nginx -t 查看具体错误）：" + firstLine(output.Stderr, output.Stdout)
		return result
	}
	result.ConfigValid = true
	result.Enabled = result.Pair == P1PairBoth && result.Maps.MarkerPresent && result.Server.MarkerPresent &&
		info.MapsMarker && info.ServerMarker && uniqueOK && result.Coverage.Matched
	result.Summary = p1StatusSummary(result, uniqueOK)
	result.Hint = p1StatusHint(result, uniqueOK)
	return result
}

// p1StatusSummary 给出一句话结论（按失败原因从具体到笼统）。
func p1StatusSummary(result P1StatusResult, uniqueOK bool) string {
	switch {
	case result.Pair == P1PairNone:
		return "P1 未启用：两份片段都不存在"
	case result.Pair == P1PairDeclarationOnly:
		return "P1 未启用：只有声明面（map 已定义但没有 if 消费，流量不变）"
	case result.Pair == P1PairServerOnly:
		return "P1 状态损坏：只有执行面（server 引用未定义变量，配置可能不合法）；请重新启用或关闭"
	case !result.Maps.MarkerPresent || !result.Server.MarkerPresent:
		return "P1 未启用：片段 marker 缺失（文件可能被手工改动）"
	case !result.Marker.Maps:
		return "P1 未生效：声明面未被 nginx 读取（dump 中没有它的 marker）"
	case !uniqueOK:
		return "P1 未生效：存在重复的 map 定义（后者覆盖前者，规则是否生效不可判定）"
	case !result.Marker.Server:
		return "P1 未生效：执行面没有被任何 server include（site 未升级到 0.10.0 或未重渲染）"
	case result.Coverage.Expected == 0:
		return "P1 未生效：没有发现 site 管理的 vhost（覆盖度为 0）"
	case !result.Coverage.Matched:
		return fmt.Sprintf("P1 覆盖不完整：%d 个 server 块中只有 %d 个写了固定 include", result.Coverage.Expected, result.Coverage.Actual)
	default:
		return fmt.Sprintf("P1 已生效：声明面 + 执行面均在位，覆盖 %d 个 server 块", result.Coverage.Expected)
	}
}

// p1StatusHint 给出下一步（与 Summary 对应）。
func p1StatusHint(result P1StatusResult, uniqueOK bool) string {
	switch {
	case result.Pair == P1PairNone:
		return "调用 l7.p1Enable 写入 " + P1MapsPath + " 与 " + P1ServerPath
	case result.Pair == P1PairDeclarationOnly:
		return "声明面已写入但执行面缺失：再次调用 l7.p1Enable 补齐，或调用 l7.p1Disable 清理"
	case result.Pair == P1PairServerOnly:
		return "执行面引用未定义的 map 变量：立即调用 l7.p1Disable 删除执行面，再重新启用"
	case !result.Maps.MarkerPresent || !result.Server.MarkerPresent:
		return "片段首行 marker 缺失：请调用 l7.p1Enable 重写（或 l7.p1Disable 清理）"
	case !result.Marker.Maps:
		return "确认 /etc/nginx/conf.d 被 include 在 http 上下文（例：nginx.conf 含 include /etc/nginx/conf.d/*.conf;）"
	case !uniqueOK:
		return "检查是否有其它片段也定义了 $kore_waf_* map 变量；重复定义会让后写者覆盖先写者"
	case !result.Marker.Server:
		return "site 需升级到 0.10.0 并把固定 include 写进每个 server{}（ADR-0068 §3.2）"
	case result.Coverage.Expected == 0:
		return "先由 site 插件创建 vhost；P1 只保护 site 渲染的 server 块"
	case !result.Coverage.Matched:
		return "让 site 重渲染全部已管理 vhost（旧 vhost 没有固定 include），再执行 l7.p1Enable"
	default:
		return "P1 已生效（全站生效；手写 vhost 与非 site 管理的 server 不在覆盖内）"
	}
}

// loadP1Fragment 读取单份片段并解析摘要 / marker；不存在不是错误。
func loadP1Fragment(env Environment, filePath, marker string) (p1FileState, P1FragmentStatus, error) {
	status := P1FragmentStatus{Path: filePath}
	meta, err := env.Stat(filePath)
	if err != nil {
		if isNotExist(err) {
			return p1FileState{Path: filePath}, status, nil
		}
		return p1FileState{Path: filePath}, status, err
	}
	if meta.IsDir {
		return p1FileState{Path: filePath}, status, NewOpError(OpFailed, filePath+" 是目录，不是片段文件")
	}
	if meta.Size > p1MaxFragmentBytes {
		return p1FileState{Path: filePath}, status, NewOpError(OpFailed, fmt.Sprintf("%s 大小 %d 超过片段上限 %d",
			filePath, meta.Size, p1MaxFragmentBytes))
	}
	content, err := env.ReadFile(filePath)
	if err != nil {
		return p1FileState{Path: filePath}, status, err
	}
	sum := sha256.Sum256(content)
	status.Exists = true
	status.Size = int64(len(content))
	status.SHA256 = hex.EncodeToString(sum[:])
	status.MarkerPresent = strings.Contains(string(content), marker)
	return p1FileState{Path: filePath, Content: content, Exists: true}, status, nil
}

// enableP1 执行启用流程；任一步失败按「执行面 → 声明面」还原并复核 -t，不 reload。
func (r *Runtime) enableP1(options P1Options) (P1ApplyResult, *pluginapi.Error) {
	result := P1ApplyResult{
		Steps:  []P1Step{},
		Maps:   P1FragmentStatus{Path: P1MapsPath},
		Server: P1FragmentStatus{Path: P1ServerPath},
	}
	mapsPrev, mapsStatus, mapsErr := loadP1Fragment(r.env, P1MapsPath, P1MapsMarker)
	if mapsErr != nil {
		return result, classify(mapsErr)
	}
	serverPrev, serverStatus, serverErr := loadP1Fragment(r.env, P1ServerPath, P1ServerMarker)
	if serverErr != nil {
		return result, classify(serverErr)
	}
	result.Maps, result.Server = mapsStatus, serverStatus
	result.Pair = p1Pair(mapsStatus.Exists, serverStatus.Exists)

	mapsContent, renderErr := RenderP1Maps(options)
	if renderErr != nil {
		return result, invalid("声明面渲染失败：" + renderErr.Error())
	}
	serverContent, renderErr := RenderP1Server(options)
	if renderErr != nil {
		return result, invalid("执行面渲染失败：" + renderErr.Error())
	}

	// 声明面先写：只写它时没有 if 消费，是惰性变更，不改变流量（ADR-0068 §3.10）。
	if err := r.l7.Write(ActionP1MapsWrite, P1MapsFileName, mapsContent); err != nil {
		result.Steps = append(result.Steps, P1Step{Action: ActionP1MapsWrite, OK: false, Detail: p1ErrText(err)})
		r.p1Restore(&result, mapsPrev, serverPrev, true, false)
		return result, p1ChannelFailure("写入声明面失败（内容策略 "+P1ContentPolicyMaps+" 拒绝或内核通道不可用）", err, result)
	}
	result.Steps = append(result.Steps, P1Step{
		Action: ActionP1MapsWrite, OK: true,
		Detail: fmt.Sprintf("已写入 %s（%d 字节，内容策略 %s）", P1MapsPath, len(mapsContent), P1ContentPolicyMaps),
	})

	// 执行面后写：它让 site 的 include 开始消费 map 变量。
	if err := r.l7.Write(ActionP1ServerWrite, P1ServerFileName, serverContent); err != nil {
		result.Steps = append(result.Steps, P1Step{Action: ActionP1ServerWrite, OK: false, Detail: p1ErrText(err)})
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1ChannelFailure("写入执行面失败（内容策略 "+P1ContentPolicyServer+" 拒绝或内核通道不可用）", err, result)
	}
	result.Steps = append(result.Steps, P1Step{
		Action: ActionP1ServerWrite, OK: true,
		Detail: fmt.Sprintf("已写入 %s（%d 字节，内容策略 %s）", P1ServerPath, len(serverContent), P1ContentPolicyServer),
	})

	// 第 2 道门：语法门。
	output, runErr := r.runL7Action(ActionNginxTest)
	if runErr != nil || output.ExitCode != 0 {
		result.Steps = append(result.Steps, p1RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1GateFailure(pluginapi.E_UPSTREAM, "nginx -t 未通过，P1 防护未生效", output, runErr,
			"配置没有被 reload；请先按上面的 nginx 错误修正语法后重试", result)
	}
	result.Steps = append(result.Steps, p1RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))

	// 第 3 道门：-T dump 的两 marker + 唯一性 + 覆盖度。
	output, runErr = r.runL7Action(ActionNginxDump)
	if runErr != nil || output.ExitCode != 0 {
		result.Steps = append(result.Steps, p1RunStep(ActionNginxDump, output, runErr, "nginx -T 通过"))
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1GateFailure(pluginapi.E_UPSTREAM, "nginx -T 未通过，无法确认 P1 是否生效", output, runErr,
			"配置没有被 reload；请先修正 nginx 配置后重试", result)
	}
	info := parseP1Dump(string(output.Stdout))
	result.Coverage = p1Coverage(info)
	if perr := p1CheckDump(info, p1ExpectedMaps(options)); perr != nil {
		result.Steps = append(result.Steps, P1Step{Action: ActionNginxDump, OK: false, Detail: perr.Message})
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1Failure(perr.Code, "P1 第 3 道门未通过", perr.Message,
			p1GateHint(perr.Code), result)
	}
	result.Coverage = p1Coverage(info)
	result.Steps = append(result.Steps, P1Step{
		Action: ActionNginxDump, OK: true,
		Detail: fmt.Sprintf("nginx -T 通过：两 marker 在位、map 定义唯一、执行面覆盖 %d/%d 个 server 块",
			result.Coverage.Actual, result.Coverage.Expected),
	})

	// 第 4 道门：前三道全绿后才 reload 一次。
	output, runErr = r.runL7Action(ActionNginxReload)
	if runErr != nil || output.ExitCode != 0 {
		result.Steps = append(result.Steps, p1RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1GateFailure(pluginapi.E_UPSTREAM, "nginx -s reload 失败，P1 防护未生效", output, runErr,
			"运行中的 nginx 仍是旧配置；两文件已还原，请修复后重试（例：systemctl status nginx 查看原因）", result)
	}
	result.Steps = append(result.Steps, p1RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))

	// 回读两文件（不把「命令退出 0」当成「文件就是我们要的内容」）。
	_, afterMaps, afterMapsErr := loadP1Fragment(r.env, P1MapsPath, P1MapsMarker)
	_, afterServer, afterServerErr := loadP1Fragment(r.env, P1ServerPath, P1ServerMarker)
	if afterMapsErr != nil || afterServerErr != nil {
		result.Applied = true
		result.Enabled = true
		result.Verified = false
		result.ConfigValid = true
		detail := "配置已 reload，但回读两文件失败"
		if afterMapsErr != nil {
			detail += "：" + p1ErrText(afterMapsErr)
		} else {
			detail += "：" + p1ErrText(afterServerErr)
		}
		return result, p1Failure(pluginapi.E_INTERNAL, "P1 已 reload 但回读失败", detail,
			"配置已 reload；请人工核对 "+P1MapsPath+" 与 "+P1ServerPath, result)
	}
	result.Maps, result.Server = afterMaps, afterServer
	result.Pair = p1Pair(afterMaps.Exists, afterServer.Exists)
	result.Applied = true
	result.Enabled = true
	result.Verified = true
	result.ConfigValid = true
	result.Reverted = false
	return result, nil
}

// disableP1 执行关闭流程：先删执行面（停止拦截）→ 再删声明面 → -t → -T → reload。
//
// 两文件本就不存在时幂等成功且不执行任何提权动作。
func (r *Runtime) disableP1() (P1ApplyResult, *pluginapi.Error) {
	result := P1ApplyResult{
		Steps:  []P1Step{},
		Maps:   P1FragmentStatus{Path: P1MapsPath},
		Server: P1FragmentStatus{Path: P1ServerPath},
	}
	mapsPrev, mapsStatus, mapsErr := loadP1Fragment(r.env, P1MapsPath, P1MapsMarker)
	if mapsErr != nil {
		return result, classify(mapsErr)
	}
	serverPrev, serverStatus, serverErr := loadP1Fragment(r.env, P1ServerPath, P1ServerMarker)
	if serverErr != nil {
		return result, classify(serverErr)
	}
	result.Maps, result.Server = mapsStatus, serverStatus
	result.Pair = p1Pair(mapsStatus.Exists, serverStatus.Exists)
	if !mapsStatus.Exists && !serverStatus.Exists {
		result.AlreadyDisabled = true
		result.Enabled = false
		result.Verified = true
		result.Reverted = true
		result.ConfigValid = true
		result.Steps = append(result.Steps, P1Step{
			Action: "p1-disable", OK: true,
			Detail: "两份片段都不存在：P1 本已关闭，未执行任何提权动作",
		})
		return result, nil
	}

	// 先删执行面：停止拦截；再删声明面：避免 server 引用未定义变量（ADR-0068 §3.10）。
	if err := r.l7.Delete(ActionP1ServerDelete, P1ServerFileName); err != nil && !isChannelNotFound(err) {
		result.Steps = append(result.Steps, P1Step{Action: ActionP1ServerDelete, OK: false, Detail: p1ErrText(err)})
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1ChannelFailure("删除执行面失败", err, result)
	}
	result.Steps = append(result.Steps, P1Step{
		Action: ActionP1ServerDelete, OK: true, Detail: "已删除 " + P1ServerPath + "（内核已先备份）",
	})
	if err := r.l7.Delete(ActionP1MapsDelete, P1MapsFileName); err != nil && !isChannelNotFound(err) {
		result.Steps = append(result.Steps, P1Step{Action: ActionP1MapsDelete, OK: false, Detail: p1ErrText(err)})
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1ChannelFailure("删除声明面失败", err, result)
	}
	result.Steps = append(result.Steps, P1Step{
		Action: ActionP1MapsDelete, OK: true, Detail: "已删除 " + P1MapsPath + "（内核已先备份）",
	})

	output, runErr := r.runL7Action(ActionNginxTest)
	if runErr != nil || output.ExitCode != 0 {
		result.Steps = append(result.Steps, p1RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1GateFailure(pluginapi.E_UPSTREAM, "删除两文件后 nginx -t 未通过", output, runErr,
			"配置没有被 reload；两文件已写回，请检查 nginx 配置后重试", result)
	}
	result.Steps = append(result.Steps, p1RunStep(ActionNginxTest, output, runErr, "nginx -t 通过"))

	// 关闭也要复核 dump：两 marker 必须都消失（可能有其它文件顶替同名片段）。
	output, runErr = r.runL7Action(ActionNginxDump)
	if runErr != nil || output.ExitCode != 0 {
		result.Steps = append(result.Steps, p1RunStep(ActionNginxDump, output, runErr, "nginx -T 通过"))
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1GateFailure(pluginapi.E_UPSTREAM, "删除两文件后 nginx -T 未通过", output, runErr,
			"配置没有被 reload；两文件已写回，请检查 nginx 配置后重试", result)
	}
	info := parseP1Dump(string(output.Stdout))
	result.Coverage = p1Coverage(info)
	if info.MapsMarker || info.ServerMarker {
		result.Steps = append(result.Steps, P1Step{Action: ActionNginxDump, OK: false,
			Detail: "nginx -T 仍包含 P1 marker（声明面=" + boolText(info.MapsMarker) + "，执行面=" + boolText(info.ServerMarker) + "）"})
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1Failure(pluginapi.E_CONFLICT, "关闭未完成：nginx -T 仍包含 P1 marker",
			"删除两文件后 dump 里仍出现 P1 marker，可能有其它文件提供同名片段（通知类冲突），已按 fail-closed 写回",
			"检查 /etc/nginx/conf.d 下是否有非本插件写入的 kore-waf-p1-*.conf/.inc", result)
	}
	result.Steps = append(result.Steps, P1Step{Action: ActionNginxDump, OK: true,
		Detail: "nginx -T 通过：两 marker 均已从 dump 消失"})

	output, runErr = r.runL7Action(ActionNginxReload)
	if runErr != nil || output.ExitCode != 0 {
		result.Steps = append(result.Steps, p1RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))
		r.p1Restore(&result, mapsPrev, serverPrev, true, true)
		return result, p1GateFailure(pluginapi.E_UPSTREAM, "nginx -s reload 失败，P1 仍按旧配置运行", output, runErr,
			"运行中的 nginx 仍是旧配置；两文件已写回，请修复后重试（例：systemctl status nginx）", result)
	}
	result.Steps = append(result.Steps, p1RunStep(ActionNginxReload, output, runErr, "nginx -s reload 成功"))

	_, afterMaps, afterMapsErr := loadP1Fragment(r.env, P1MapsPath, P1MapsMarker)
	_, afterServer, afterServerErr := loadP1Fragment(r.env, P1ServerPath, P1ServerMarker)
	if afterMapsErr != nil || afterServerErr != nil {
		result.Applied = true
		result.Enabled = false
		result.Verified = false
		result.ConfigValid = true
		detail := "配置已 reload，但回读两文件失败"
		if afterMapsErr != nil {
			detail += "：" + p1ErrText(afterMapsErr)
		} else {
			detail += "：" + p1ErrText(afterServerErr)
		}
		return result, p1Failure(pluginapi.E_INTERNAL, "P1 已 reload 但回读失败", detail,
			"配置已 reload；请人工确认 "+P1MapsPath+" 与 "+P1ServerPath+" 已删除", result)
	}
	result.Maps, result.Server = afterMaps, afterServer
	result.Pair = p1Pair(afterMaps.Exists, afterServer.Exists)
	result.Applied = true
	result.Enabled = false
	result.Verified = true
	result.ConfigValid = true
	result.Reverted = false
	return result, nil
}

// p1Restore 按「执行面 → 声明面」逆序还原，并在还原后跑一次 nginx -t 复核。
//
// 只还原本次可能被改动的文件（restoreMaps / restoreServer 由失败点决定），避免在
// 写盘前就被拒的情况下产生无意义的宿主写审计。
func (r *Runtime) p1Restore(result *P1ApplyResult, maps, server p1FileState, restoreMaps, restoreServer bool) {
	ok := true
	if restoreServer {
		if restored := r.p1RestoreFile(result, P1ServerFileName, ActionP1ServerWrite, ActionP1ServerDelete, server); !restored {
			ok = false
		}
	}
	if restoreMaps {
		if restored := r.p1RestoreFile(result, P1MapsFileName, ActionP1MapsWrite, ActionP1MapsDelete, maps); !restored {
			ok = false
		}
	}
	output, runErr := r.runL7Action(ActionNginxTest)
	step := p1RunStep(ActionNginxTest, output, runErr, "回滚后 nginx -t 通过")
	result.Steps = append(result.Steps, step)
	result.Reverted = ok
	result.ConfigValid = step.OK
}

// p1RestoreFile 还原单个文件：原来存在就写回原文，原来不存在就删除。
func (r *Runtime) p1RestoreFile(result *P1ApplyResult, name, writeAction, deleteAction string, previous p1FileState) bool {
	if previous.Exists {
		if err := r.l7.Write(writeAction, name, previous.Content); err != nil {
			result.Steps = append(result.Steps, P1Step{Action: writeAction, OK: false,
				Detail: "回滚写回失败：" + p1ErrText(err)})
			return false
		}
		result.Steps = append(result.Steps, P1Step{Action: writeAction, OK: true, Detail: "已写回操作前的 " + name})
		return true
	}
	// P2-4：操作前不存在 ≠ 本次一定写过。写入可能在内容门 / 通道就被拒（例如 `.inc`
	// 被通用扩展名校验拒绝），文件从未落盘；此时「删除」不是必需的还原动作，先探测
	// 一次，不存在就直接判定已还原（detail 标 never_existed），避免把「本就不存在」
	// 报成回滚失败（reverted=false 会误导 UI 以为有残留）。
	if _, err := r.env.Stat(previous.Path); err != nil && isNotExist(err) {
		result.Steps = append(result.Steps, P1Step{Action: deleteAction, OK: true,
			Detail: "从未存在（never_existed）：" + name + " 本次未落盘，无需删除"})
		return true
	}
	if err := r.l7.Delete(deleteAction, name); err != nil && !isChannelNotFound(err) {
		result.Steps = append(result.Steps, P1Step{Action: deleteAction, OK: false,
			Detail: "回滚删除失败：" + p1ErrText(err)})
		return false
	}
	result.Steps = append(result.Steps, P1Step{Action: deleteAction, OK: true, Detail: "已删除新写入的 " + name})
	return true
}

// p1RunStep 把一次 nginx 动作转成可读步骤（失败带首行错误）。
func p1RunStep(action string, output RootActionOutput, runErr error, successDetail string) P1Step {
	if runErr != nil {
		return P1Step{Action: action, OK: false, Detail: trimLine([]byte(runErr.Error()), 300)}
	}
	if output.ExitCode != 0 {
		return P1Step{Action: action, OK: false, Detail: firstLine(output.Stderr, output.Stdout)}
	}
	return P1Step{Action: action, OK: true, Detail: successDetail}
}

// p1GateFailure 组装「四道门之一失败」的协议错误（带三字段与步骤）。
func p1GateFailure(code, summary string, output RootActionOutput, runErr error, hint string, result P1ApplyResult) *pluginapi.Error {
	detail := firstLine(output.Stderr, output.Stdout)
	if runErr != nil {
		detail = trimLine([]byte(runErr.Error()), 300)
	}
	if detail == "" {
		detail = "无 stderr 输出"
	}
	return p1Failure(code, summary, detail, hint, result)
}

// p1ChannelFailure 把通道 / 受控写错误映射为协议错误，并带上三字段。
func p1ChannelFailure(summary string, err error, result P1ApplyResult) *pluginapi.Error {
	var channel *ChannelError
	if errors.As(err, &channel) {
		code := channel.Code
		switch channel.Code {
		case CodeNeedRoot, CodeNoSystemd, pluginapi.E_UNAUTHORIZED,
			pluginapi.E_UNSUPPORTED, pluginapi.E_INVALID, pluginapi.E_CONFLICT:
		default:
			code = pluginapi.E_UPSTREAM
		}
		return p1Failure(code, summary, channel.Message, channel.Hint, result)
	}
	perr := classify(err)
	return p1Failure(perr.Code, summary, perr.Message, "", result)
}

// p1Failure 组装失败错误：中文可读 message + 结构化 detail（三字段 / 步骤 / 覆盖度）。
func p1Failure(code, summary, detail, hint string, result P1ApplyResult) *pluginapi.Error {
	message := summary + "：" + detail
	if hint != "" {
		message += "（" + hint + "）"
	}
	payload := struct {
		Hint        string     `json:"hint"`
		Reverted    bool       `json:"reverted"`
		ConfigValid bool       `json:"config_valid"`
		Verified    bool       `json:"verified"`
		Pair        string     `json:"pair"`
		Coverage    P1Coverage `json:"coverage"`
		Steps       []P1Step   `json:"steps"`
	}{Hint: hint, Reverted: result.Reverted, ConfigValid: result.ConfigValid, Verified: result.Verified,
		Pair: result.Pair, Coverage: result.Coverage, Steps: result.Steps}
	data, err := json.Marshal(payload)
	if err != nil {
		data = nil
	}
	return &pluginapi.Error{Code: code, Message: message, Detail: data}
}

// p1GateHint 给第 3 道门的失败原因配「下一步」。
func p1GateHint(code string) string {
	switch code {
	case pluginapi.E_CONFLICT:
		return "检查是否有其它片段重复定义 $kore_waf_* map 变量（重复定义会让后写者覆盖先写者）"
	case pluginapi.E_UNSUPPORTED:
		return "确认 site 已升级到 0.10.0，并把固定 include 写进每个 server{}；未重渲染的 vhost 会留下覆盖缺口"
	default:
		return "检查 nginx -T 输出与 /etc/nginx/conf.d 布局"
	}
}

// p1ExpectedMaps 返回本次渲染应出现在 dump 里的 map 目标变量。
func p1ExpectedMaps(options P1Options) []string {
	targets := make([]string, 0, 2)
	if len(options.UAPatterns) > 0 {
		targets = append(targets, P1UAMapTarget)
	}
	if len(options.BlockScanners) > 0 {
		targets = append(targets, P1ScanMapTarget)
	}
	return targets
}

// p1Pair 根据两文件存在性给配对状态。
func p1Pair(mapsExists, serverExists bool) string {
	switch {
	case mapsExists && serverExists:
		return P1PairBoth
	case mapsExists:
		return P1PairDeclarationOnly
	case serverExists:
		return P1PairServerOnly
	default:
		return P1PairNone
	}
}

// p1ErrText 把通道错误收敛成单行短文本。
func p1ErrText(err error) string {
	if err == nil {
		return ""
	}
	return trimLine([]byte(err.Error()), 300)
}

// boolText 把布尔值转成中文（错误步骤里可读）。
func boolText(value bool) string {
	if value {
		return "是"
	}
	return "否"
}
