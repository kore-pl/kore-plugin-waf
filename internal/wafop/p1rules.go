package wafop

import (
	"fmt"
	"strings"
)

// P1 规则回读：把已落盘的两份 canonical 片段解析回方法入参形状（只读）。
//
// 为什么要回读而不是「写的时候记一份」：p1Status 是纯只读查询，不能依赖进程内缓存
// （插件重启、手工改动、回滚写回都会让缓存与磁盘不一致）。唯一可信来源是磁盘上的
// 两份片段——它们由 RenderP1Maps / RenderP1Server 唯一渲染，形状固定，因此可以严格
// 反解；任何不符合 canonical 形状的内容都视为「不可安全回填」，返回解析失败而不是
// 猜一个近似值（UI 宁可不回填，也不能把错的规则填进表单）。
//
// 解析边界（与渲染器逐条对齐）：
//   - 声明面：首行 marker + 0..2 个 map 块（UA map / 扫描 map，各至多一次），块内
//     第一条固定 `default 0;`，其余 `~*<pattern> 1;`；扫描条目反解回转义前的 URI 前缀，
//     并用 p1ScannerPattern 逐字回渲染校验；
//   - 执行面：首行 marker + 可选 `valid_referers none blocked server_names <域名…>;`
//     + `if ($布尔) { return 403|444; }` 块；valid_referers 与 if ($invalid_referer)
//     必须成对；
//   - 交叉校验：两份片段必须描述同一组规则（UA / 扫描的 map 与 if 同时出现或同时缺席）。
//     只落一份或内容被改到只对上一半时，规则状态不可信，按解析失败处理。

// parseP1Rules 解析两份片段并做交叉校验；任一失败都返回空规则 + 原因。
func parseP1Rules(mapsContent, serverContent []byte) (P1Rules, error) {
	mapsInfo, err := parseP1MapsFragment(mapsContent)
	if err != nil {
		return emptyP1Rules(), fmt.Errorf("声明面解析失败：%w", err)
	}
	serverInfo, err := parseP1ServerFragment(serverContent)
	if err != nil {
		return emptyP1Rules(), fmt.Errorf("执行面解析失败：%w", err)
	}
	if mapsInfo.HasUA != serverInfo.HasUA {
		return emptyP1Rules(), fmt.Errorf("两文件规则不一致：声明面%s $%s，执行面%s对应的 if 拦截（规则是否生效不可判定）",
			p1PresentText(mapsInfo.HasUA), P1UAMapTarget, p1PresentText(serverInfo.HasUA))
	}
	if mapsInfo.HasScan != serverInfo.HasScan {
		return emptyP1Rules(), fmt.Errorf("两文件规则不一致：声明面%s $%s，执行面%s对应的 if 拦截（规则是否生效不可判定）",
			p1PresentText(mapsInfo.HasScan), P1ScanMapTarget, p1PresentText(serverInfo.HasScan))
	}
	rules := emptyP1Rules()
	rules.UAPatterns = append(rules.UAPatterns, mapsInfo.UAPatterns...)
	rules.BlockScanners = append(rules.BlockScanners, mapsInfo.BlockScanners...)
	rules.RefererAllow = append(rules.RefererAllow, serverInfo.RefererAllow...)
	return rules, nil
}

// p1StatusRules 把两份片段的读取结果转成规则快照。
//
// 只读查询的降级口径：读取失败 / 解析失败 / 两文件不一致都只清空规则并写 RulesError，
// 不返回协议错误——status 其余字段（pair / enabled / summary）仍照常给出。
func p1StatusRules(maps, server p1FileState, mapsErr, serverErr error) (P1Rules, string) {
	if mapsErr != nil {
		return emptyP1Rules(), "声明面读取失败：" + p1ErrText(mapsErr)
	}
	if serverErr != nil {
		return emptyP1Rules(), "执行面读取失败：" + p1ErrText(serverErr)
	}
	// 单文件缺失：pair 已表达状态，不解析半份规则（半份规则不能代表生效配置）。
	if !maps.Exists || !server.Exists {
		return emptyP1Rules(), ""
	}
	rules, err := parseP1Rules(maps.Content, server.Content)
	if err != nil {
		return emptyP1Rules(), err.Error()
	}
	return rules, ""
}

// p1MapsParse 是声明面的解析结果。
type p1MapsParse struct {
	// UAPatterns / BlockScanners 是 map 条目按落盘顺序反解出的规则。
	UAPatterns    []string
	BlockScanners []string
	// HasUA / HasScan 表示对应 map 块是否存在（交叉校验用）。
	HasUA   bool
	HasScan bool
}

// p1ServerParse 是执行面的解析结果。
type p1ServerParse struct {
	// RefererAllow 是 valid_referers 的域名列表（不含 fixed 前缀）。
	RefererAllow []string
	// HasUA / HasScan 表示对应 if 块是否存在（交叉校验用）。
	HasUA   bool
	HasScan bool
	// HasReferer / HasInvalidReferer 表示防盗链成对指令是否出现。
	HasReferer        bool
	HasInvalidReferer bool
}

// parseP1MapsFragment 严格反解声明面。
func parseP1MapsFragment(content []byte) (p1MapsParse, error) {
	out := p1MapsParse{UAPatterns: []string{}, BlockScanners: []string{}}
	lines := p1FragmentLines(content)
	if len(lines) == 0 {
		return out, fmt.Errorf("文件内容为空")
	}
	if !strings.HasPrefix(lines[0], P1MapsMarker) {
		return out, fmt.Errorf("首行不是 %q（文件可能被手工改动）", P1MapsMarker)
	}
	index := 1
	for index < len(lines) {
		line := strings.TrimSpace(lines[index])
		index++
		if line == "" {
			continue
		}
		var target string
		switch line {
		case "map $http_user_agent $" + P1UAMapTarget + " {":
			if out.HasUA {
				return out, fmt.Errorf("$%s 的 map 块重复", P1UAMapTarget)
			}
			out.HasUA = true
			target = P1UAMapTarget
		case "map $request_uri $" + P1ScanMapTarget + " {":
			if out.HasScan {
				return out, fmt.Errorf("$%s 的 map 块重复", P1ScanMapTarget)
			}
			out.HasScan = true
			target = P1ScanMapTarget
		default:
			return out, fmt.Errorf("第 %d 行不是预期的 map 块起始：%q", index, line)
		}
		patterns, next, err := parseP1MapBlock(lines, index, target)
		if err != nil {
			return out, err
		}
		index = next
		for _, pattern := range patterns {
			if target == P1UAMapTarget {
				if err := validateP1Pattern(pattern); err != nil {
					return out, fmt.Errorf("UA pattern %q 不符合 K-RE：%w", pattern, err)
				}
				out.UAPatterns = append(out.UAPatterns, pattern)
				continue
			}
			prefix, err := p1ScannerPrefixFromPattern(pattern)
			if err != nil {
				return out, fmt.Errorf("目录扫描 pattern %q 无法反解：%w", pattern, err)
			}
			out.BlockScanners = append(out.BlockScanners, prefix)
		}
	}
	if !out.HasUA && !out.HasScan {
		return out, fmt.Errorf("没有找到 $%s / $%s 的 map 块", P1UAMapTarget, P1ScanMapTarget)
	}
	return out, nil
}

// parseP1MapBlock 解析一个 map 块（起始行已消费），返回条目与下一行下标。
func parseP1MapBlock(lines []string, index int, target string) ([]string, int, error) {
	if index >= len(lines) {
		return nil, index, fmt.Errorf("$%s 的 map 块缺少 default 行与右花括号", target)
	}
	if line := strings.TrimSpace(lines[index]); line != "default 0;" {
		return nil, index, fmt.Errorf("$%s 的 map 块第一条必须是 default 0;（当前 %q）", target, line)
	}
	index++
	patterns := make([]string, 0, 8)
	for {
		if index >= len(lines) {
			return nil, index, fmt.Errorf("$%s 的 map 块缺少右花括号", target)
		}
		body := strings.TrimSpace(lines[index])
		index++
		if body == "" {
			continue
		}
		if body == "}" {
			return patterns, index, nil
		}
		if !strings.HasPrefix(body, "~*") || !strings.HasSuffix(body, " 1;") {
			return nil, index, fmt.Errorf("$%s 的 map 块中第 %d 行不是 ~*<pattern> 1; 形式：%q", target, index, body)
		}
		pattern := strings.TrimSuffix(strings.TrimPrefix(body, "~*"), " 1;")
		if pattern == "" {
			return nil, index, fmt.Errorf("$%s 的 map 块中第 %d 行 pattern 为空", target, index)
		}
		patterns = append(patterns, pattern)
	}
}

// parseP1ServerFragment 严格反解执行面。
func parseP1ServerFragment(content []byte) (p1ServerParse, error) {
	out := p1ServerParse{RefererAllow: []string{}}
	lines := p1FragmentLines(content)
	if len(lines) == 0 {
		return out, fmt.Errorf("文件内容为空")
	}
	if !strings.HasPrefix(lines[0], P1ServerMarker) {
		return out, fmt.Errorf("首行不是 %q（文件可能被手工改动）", P1ServerMarker)
	}
	index := 1
	for index < len(lines) {
		line := strings.TrimSpace(lines[index])
		index++
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "valid_referers "):
			domains, err := parseP1ValidReferers(line, out.HasReferer)
			if err != nil {
				return out, err
			}
			out.HasReferer = true
			out.RefererAllow = append(out.RefererAllow, domains...)
		case line == "if ($"+P1UAMapTarget+") {":
			if out.HasUA {
				return out, fmt.Errorf("$%s 的 if 块重复", P1UAMapTarget)
			}
			out.HasUA = true
			if next, err := consumeP1ReturnBlock(lines, index, "403"); err != nil {
				return out, err
			} else {
				index = next
			}
		case line == "if ($"+P1ScanMapTarget+") {":
			if out.HasScan {
				return out, fmt.Errorf("$%s 的 if 块重复", P1ScanMapTarget)
			}
			out.HasScan = true
			if next, err := consumeP1ReturnBlock(lines, index, "444"); err != nil {
				return out, err
			} else {
				index = next
			}
		case line == "if ($invalid_referer) {":
			if out.HasInvalidReferer {
				return out, fmt.Errorf("if ($invalid_referer) 块重复")
			}
			out.HasInvalidReferer = true
			if next, err := consumeP1ReturnBlock(lines, index, "403"); err != nil {
				return out, err
			} else {
				index = next
			}
		default:
			return out, fmt.Errorf("第 %d 行不是预期的执行面指令：%q", index, line)
		}
	}
	if out.HasReferer != out.HasInvalidReferer {
		return out, fmt.Errorf("valid_referers 与 if ($invalid_referer) 必须成对出现（当前 %s / %s）",
			p1PresentText(out.HasReferer), p1PresentText(out.HasInvalidReferer))
	}
	if !out.HasUA && !out.HasScan && !out.HasReferer {
		return out, fmt.Errorf("执行面没有任何拦截规则")
	}
	return out, nil
}

// parseP1ValidReferers 解析 valid_referers 行；duplicated 为真说明已经出现过一次。
func parseP1ValidReferers(line string, duplicated bool) ([]string, error) {
	if duplicated {
		return nil, fmt.Errorf("valid_referers 行重复")
	}
	if !strings.HasSuffix(line, ";") {
		return nil, fmt.Errorf("valid_referers 行缺少结尾分号：%q", line)
	}
	fields := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(line, "valid_referers "), ";"))
	if len(fields) < 3 || fields[0] != "none" || fields[1] != "blocked" || fields[2] != "server_names" {
		return nil, fmt.Errorf("valid_referers 必须以 none blocked server_names 开头：%q", line)
	}
	domains := fields[3:]
	if len(domains) == 0 {
		return nil, fmt.Errorf("valid_referers 没有允许域名：%q", line)
	}
	if len(domains) > P1MaxRefererDomains {
		return nil, fmt.Errorf("valid_referers 域名超过上限 %d 个（当前 %d）", P1MaxRefererDomains, len(domains))
	}
	seen := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		if err := validateP1RefererDomain(domain); err != nil {
			return nil, fmt.Errorf("valid_referers 域名 %q 非法：%w", domain, err)
		}
		if _, duplicate := seen[domain]; duplicate {
			return nil, fmt.Errorf("valid_referers 域名 %q 重复", domain)
		}
		seen[domain] = struct{}{}
	}
	return domains, nil
}

// consumeP1ReturnBlock 解析 `return <code>;` + `}` 两行（跳过空行），返回到右花括号后的下标。
func consumeP1ReturnBlock(lines []string, index int, code string) (int, error) {
	want := "return " + code + ";"
	for index < len(lines) && strings.TrimSpace(lines[index]) == "" {
		index++
	}
	if index >= len(lines) {
		return index, fmt.Errorf("if 块缺少 %q 与右花括号", want)
	}
	if line := strings.TrimSpace(lines[index]); line != want {
		return index, fmt.Errorf("if 块的返回语句必须是 %q（当前 %q）", want, line)
	}
	index++
	for index < len(lines) && strings.TrimSpace(lines[index]) == "" {
		index++
	}
	if index >= len(lines) {
		return index, fmt.Errorf("if 块缺少右花括号")
	}
	if line := strings.TrimSpace(lines[index]); line != "}" {
		return index, fmt.Errorf("if 块的返回语句后必须是右花括号（当前 %q）", line)
	}
	return index + 1, nil
}

// p1ScannerPrefixFromPattern 把扫描 map 的锚定 pattern 反解回 URI 前缀。
//
// 先按 p1ScannerPattern 的转义白名单逐字反转义，再走一次 validateP1ScannerPrefix，
// 最后用 p1ScannerPattern 回渲染并逐字比对——确保「解析出来的前缀」再渲染一次仍是
// 落盘的同一 pattern（不做近似反解）。
func p1ScannerPrefixFromPattern(pattern string) (string, error) {
	if !strings.HasPrefix(pattern, "^") {
		return "", fmt.Errorf("目录扫描 pattern 必须以 ^ 锚定")
	}
	var builder strings.Builder
	for index := 1; index < len(pattern); {
		char := pattern[index]
		if char != '\\' {
			builder.WriteByte(char)
			index++
			continue
		}
		if index+1 >= len(pattern) {
			return "", fmt.Errorf("pattern 以裸转义符结尾")
		}
		escaped := pattern[index+1]
		if !strings.ContainsRune(`.+*?()[]{}|^$\`, rune(escaped)) {
			return "", fmt.Errorf("转义 %q 不在目录前缀渲染器的白名单内", pattern[index:index+2])
		}
		builder.WriteByte(escaped)
		index += 2
	}
	prefix := builder.String()
	if err := validateP1ScannerPrefix(prefix); err != nil {
		return "", err
	}
	if rendered := p1ScannerPattern(prefix); rendered != pattern {
		return "", fmt.Errorf("pattern %q 不是渲染器对该前缀的规范形式（应为 %q）", pattern, rendered)
	}
	return prefix, nil
}

// p1FragmentLines 把片段内容拆成行（去 CR、去末尾空行）。
func p1FragmentLines(content []byte) []string {
	raw := strings.Split(string(content), "\n")
	lines := make([]string, len(raw))
	for index, line := range raw {
		lines[index] = strings.TrimSuffix(line, "\r")
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// p1PresentText 把「有 / 无」写成可读文本（解析失败信息用）。
func p1PresentText(present bool) string {
	if present {
		return "有"
	}
	return "没有"
}
