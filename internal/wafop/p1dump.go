package wafop

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// P1 第 3 道门（生效性 + 唯一性 + 覆盖度）的 `nginx -T` dump 解析。
//
// 为什么 `nginx -t` 不够（ADR-0068 §3.9 / §9 T5/T12）：
//  1. `-t` 只证明能解析，不证明片段被 include——「写了没生效」时 `-t` 仍 exit 0；
//  2. nginx 接受重复 `map` 变量且后者覆盖前者——`-t` exit 0、dump 出现 2 条定义，
//     运行时后定义生效；只查 marker 会把「规则被覆盖」误报成「已生效」；
//  3. 只重渲染了部分 vhost 时，site vhost 段内的固定 include 行数少于 server 块数，
//     防护部分生效但不报错——用覆盖度交叉校验把「部分生效」变成显式失败。
//
// dump 格式（nginx -T）：每个被读取的配置文件前有一行
// `# configuration file <绝对路径>:`，随后是该文件原文。
//
// 关键事实（真机 nginx 1.22.1 实测，task-63 P0-2 修正）：同一文件被 include 多次时
// nginx 只输出**一段**，所以 `.inc` 段数并不等于 include 次数（ADR-0068 §9 T15 的
// 「同一文件 include 多次就出现多段」假设与真机不符）。覆盖度的实际值改为数 site
// 管理 vhost 段内的固定 include 行数；`.inc` 段数只保留为辅助字段（排障对照），
// 不参与覆盖度判据。

// p1DumpInfo 是一次 `nginx -T` 的解析结果。
type p1DumpInfo struct {
	// MapsMarker 表示 dump 里出现了声明面文件段且含其 marker。
	MapsMarker bool
	// ServerMarker 表示 dump 里出现了执行面文件段且含其 marker。
	ServerMarker bool
	// MapDefinitions 是 `$kore_waf_*` 目标变量 → map 定义次数（唯一性判据）。
	MapDefinitions map[string]int
	// IncSections 是执行面 `.inc` 在 dump 中出现的文件段数。仅作辅助字段：
	// nginx 对同一被 include 文件只输出一段，不能用它判断 include 次数。
	IncSections int
	// IncIncludes 是 site 管理 vhost 段内固定 include 行数（覆盖度实际值）。
	IncIncludes int
	// SiteServers 是 site 管理 vhost 里的 `server {` 块总数（覆盖度期望值）。
	SiteServers int
}

// p1BlockHeaderPrefix 是 `nginx -T` 的文件段头前缀。
const p1BlockHeaderPrefix = "# configuration file "

// p1SiteVhostPrefix / p1SiteVhostSuffix 限定「site 插件管理的 vhost」文件名形状。
const (
	p1SiteVhostPrefix = "kore-site-"
	p1SiteVhostSuffix = ".conf"
)

var (
	// p1MapDefinitionPattern 匹配 map 定义行并捕获目标变量（与 nginx.waf.v2 的 canonical 头一致）。
	p1MapDefinitionPattern = regexp.MustCompile(`^[ \t]*map[ \t]+\$[A-Za-z0-9_]+[ \t]+\$(kore_waf_[a-z0-9_]{1,32})[ \t]*\{`)
	// p1ServerBlockPattern 匹配 server 块起始行（site 渲染为列 0，这里容忍缩进）。
	p1ServerBlockPattern = regexp.MustCompile(`^[ \t]*server[ \t]*\{`)
	// p1IncludeLinePattern 匹配 site 在每个 server{} 内渲染的固定 include 行
	// （逐字见 kore-plugin-site `render.go`；注释行以 `#` 开头，不会命中）。
	p1IncludeLinePattern = regexp.MustCompile(`^[ \t]*include[ \t]+` + regexp.QuoteMeta(P1IncludeGlob) + `[ \t]*;`)
)

// parseP1Dump 解析 `nginx -T` 输出。
func parseP1Dump(dump string) p1DumpInfo {
	info := p1DumpInfo{MapDefinitions: map[string]int{}}
	var sectionPath string
	var section []string
	flush := func() {
		if sectionPath == "" {
			return
		}
		base := path.Base(sectionPath)
		content := strings.Join(section, "\n")
		switch {
		case base == P1MapsFileName:
			if strings.Contains(content, P1MapsMarker) {
				info.MapsMarker = true
			}
		case base == P1ServerFileName:
			info.IncSections++
			if strings.Contains(content, P1ServerMarker) {
				info.ServerMarker = true
			}
		case isP1SiteVhost(base):
			info.SiteServers += countP1ServerBlocks(content)
			info.IncIncludes += countP1IncludeLines(content)
		}
	}
	for _, rawLine := range strings.Split(dump, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.HasPrefix(line, p1BlockHeaderPrefix) && strings.HasSuffix(line, ":") {
			flush()
			sectionPath = strings.TrimSuffix(strings.TrimPrefix(line, p1BlockHeaderPrefix), ":")
			section = section[:0]
			continue
		}
		if matches := p1MapDefinitionPattern.FindStringSubmatch(line); matches != nil {
			info.MapDefinitions[matches[1]]++
		}
		if sectionPath != "" {
			section = append(section, line)
		}
	}
	flush()
	return info
}

// isP1SiteVhost 判断 dump 段是否 site 插件管理的 vhost 文件。
func isP1SiteVhost(base string) bool {
	return strings.HasPrefix(base, p1SiteVhostPrefix) && strings.HasSuffix(base, p1SiteVhostSuffix)
}

// countP1ServerBlocks 统计一个 vhost 文件内容里的 server 块数。
func countP1ServerBlocks(content string) int {
	count := 0
	for _, line := range strings.Split(content, "\n") {
		if p1ServerBlockPattern.MatchString(strings.TrimSuffix(line, "\r")) {
			count++
		}
	}
	return count
}

// countP1IncludeLines 统计一个 site vhost 文件内容里的固定 include 行数。
//
// 这是覆盖度的实际值：一个 server 块写了 include 才会消费执行面，行数即「被保护的
// server 块数」。用行数而不是 `.inc` 段数，是因为 nginx -T 对同一被 include 文件
// 只打印一段（真机事实，见文件头）。
func countP1IncludeLines(content string) int {
	count := 0
	for _, line := range strings.Split(content, "\n") {
		if p1IncludeLinePattern.MatchString(strings.TrimSuffix(line, "\r")) {
			count++
		}
	}
	return count
}

// p1Coverage 从 dump 结果计算覆盖度。
//
// 期望 = site vhost 的 `server {` 块数；实际 = 这些 vhost 段内的固定 include 行数；
// `.inc` 段数只作为辅助字段回传，不参与 matched 判定。
func p1Coverage(info p1DumpInfo) P1Coverage {
	return P1Coverage{
		Expected:    info.SiteServers,
		Actual:      info.IncIncludes,
		IncSections: info.IncSections,
		Matched:     info.SiteServers > 0 && info.SiteServers == info.IncIncludes,
	}
}

// p1CheckDumpUnique 判唯一性：每个 `$kore_waf_*` map 定义在 dump 中恰好 1 次。
//
// 额外要求 expected 里的变量至少出现一次——声明面文件被 include 且内容完整时它们
// 必然在 dump 里；缺失意味着「声明面写成功但 dump 内容被其它文件覆盖/截断」，属
// 静默失效，必须拦。
func p1CheckDumpUnique(info p1DumpInfo, expected []string) *pluginapi.Error {
	for _, target := range expected {
		if info.MapDefinitions[target] == 0 {
			return &pluginapi.Error{
				Code:    pluginapi.E_CONFLICT,
				Message: "nginx -T 的配置 dump 里没有 $" + target + " 的 map 定义：声明面可能被其它片段覆盖（重复 map 变量时后者覆盖前者）",
			}
		}
	}
	for target, count := range info.MapDefinitions {
		if count != 1 {
			return &pluginapi.Error{
				Code:    pluginapi.E_CONFLICT,
				Message: "nginx -T 的配置 dump 里 $" + target + " 的 map 定义了 " + p1Itoa(count) + " 次：nginx 接受重复定义且后者覆盖前者，规则是否生效不可判定，已按 fail-closed 拒绝",
			}
		}
	}
	return nil
}

// p1CheckDumpCoverage 判覆盖度：site vhost 段内的固定 include 行数必须等于 server 块数。
func p1CheckDumpCoverage(info p1DumpInfo) *pluginapi.Error {
	if info.SiteServers == 0 {
		return &pluginapi.Error{
			Code:    pluginapi.E_UNSUPPORTED,
			Message: "nginx -T 中没有发现 site 管理的 vhost（kore-site-*.conf）：P1 只覆盖 site 渲染的 server 块，当前没有任何 vhost 可被保护（dump 中执行面 include 行 " + p1Itoa(info.IncIncludes) + " 行、.inc 文件段 " + p1Itoa(info.IncSections) + " 段，均不能替代 server 块计数）",
		}
	}
	if info.IncIncludes != info.SiteServers {
		return &pluginapi.Error{
			Code: pluginapi.E_UNSUPPORTED,
			Message: "P1 覆盖度不足：site vhost 的 " + p1Itoa(info.SiteServers) + " 个 server 块中只有 " +
				p1Itoa(info.IncIncludes) + " 个写了固定 include（`include " + P1IncludeGlob + ";`）；" +
				"执行面 .inc 在 dump 中是 " + p1Itoa(info.IncSections) + " 段（同一文件被 include 多次也只输出一段，不能当 include 次数）。" +
				"site 需升级到 0.10.0 并重渲染全部 vhost；部分 vhost 没有固定 include 时 P1 只保护了一部分站点",
		}
	}
	return nil
}

// p1CheckDump 依次执行第 3 道门的判据（顺序固定：marker → 唯一性 → 覆盖度）。
func p1CheckDump(info p1DumpInfo, expectedMaps []string) *pluginapi.Error {
	if !info.MapsMarker {
		return &pluginapi.Error{
			Code:    pluginapi.E_UNSUPPORTED,
			Message: "nginx -T 的配置 dump 里没有 " + P1MapsFileName + " 的 marker：声明面已写入但未被 nginx 读取（确认 /etc/nginx/conf.d 被 include 在 http 上下文）",
		}
	}
	if err := p1CheckDumpUnique(info, expectedMaps); err != nil {
		return err
	}
	if !info.ServerMarker {
		return &pluginapi.Error{
			Code:    pluginapi.E_UNSUPPORTED,
			Message: "nginx -T 的配置 dump 里没有 " + P1ServerFileName + " 的 marker：执行面没有被任何 server 块 include（site 未升级到 0.10.0 或未重渲染）",
		}
	}
	return p1CheckDumpCoverage(info)
}

// p1Itoa 是 strconv.Itoa 的薄封装（集中一处便于阅读 dump 判据）。
func p1Itoa(value int) string { return strconv.Itoa(value) }
