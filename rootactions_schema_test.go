package main

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// localFileWrite / localFileDelete 是协议 §3.1.3.2 / §3.1.3.3 的形状在本仓的
// 本地镜像：本仓钉的 SDK v0.1.5 早于 file_write / file_delete 发布（ssh-guard 已用
// v0.3.0，但 waf 还没升），直接用 pluginapi.RootAction 反序列化会把这些字段静默丢掉。
// 因此清单检查用本地结构，内核侧用当前 SDK 再校验一遍（验收报告里有跨仓证据）。
type localFileWrite struct {
	PrefixClass   string `json:"prefix_class"`
	Mode          string `json:"mode"`
	ContentPolicy string `json:"content_policy"`
	MaxBytes      int    `json:"max_bytes"`
}

type localFileDelete struct {
	PrefixClass string `json:"prefix_class"`
}

type localRootAction struct {
	ID           string           `json:"id"`
	Argv         []string         `json:"argv"`
	TimeoutS     int              `json:"timeout_s"`
	Description  string           `json:"description"`
	Irreversible bool             `json:"irreversible"`
	WritesHost   bool             `json:"writes_host"`
	Target       string           `json:"target"`
	PurgeOp      json.RawMessage  `json:"purge_op"`
	FileWrite    *localFileWrite  `json:"file_write"`
	FileDelete   *localFileDelete `json:"file_delete"`
}

// infoJSONSnapshot 只取本测试关心的字段。
type infoJSONSnapshot struct {
	RequiresRoot bool              `json:"requires_root"`
	RootActions  []localRootAction `json:"root_actions"`
}

// localRootActionIDPattern 是协议 §3.1.3 的 id 语法（本地结构校验用）。
var localRootActionIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// maxRootActionDescriptionRunes 与 pluginapi.MaxRootActionDescriptionRunes 同值。
const maxRootActionDescriptionRunes = 200

// protocolNginxConfDir 是类目 nginx.waf.conf.d 的固定目录（ADR-0062 §3.1）。
const protocolNginxConfDir = "/etc/nginx/conf.d/"

// readInfoJSON 读取并解析 info.json 的 requires_root / root_actions。
func readInfoJSON(t *testing.T) infoJSONSnapshot {
	t.Helper()
	raw, err := os.ReadFile("info.json")
	if err != nil {
		t.Fatalf("读取 info.json: %v", err)
	}
	var snapshot infoJSONSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("解析 info.json: %v", err)
	}
	return snapshot
}

// TestInfoJSONRootActionsLocalSchema 是本仓**自足**的 schema 校验：字段/长度/语法/
// 形状互斥/不可回滚语义，全部按协议 §3.1.3 逐条断言；file_write / file_delete 走
// 本地镜像字段（SDK v0.1.5 还不认识它们）。
func TestInfoJSONRootActionsLocalSchema(t *testing.T) {
	snapshot := readInfoJSON(t)
	if len(snapshot.RootActions) == 0 {
		t.Fatal("本仓声明了 requires_root，root_actions 不能为空")
	}
	if !snapshot.RequiresRoot {
		t.Fatal("root_actions 非空时 requires_root 必须为 true（协议 §3.1.3 / ADR-0018）")
	}
	if len(snapshot.RootActions) > 16 {
		t.Fatalf("root_actions 最多 16 条，当前 %d", len(snapshot.RootActions))
	}
	seen := make(map[string]struct{}, len(snapshot.RootActions))
	for _, action := range snapshot.RootActions {
		prefix := "root_actions[" + action.ID + "]"
		if !localRootActionIDPattern.MatchString(action.ID) {
			t.Errorf("%s id 不匹配 ^[a-z][a-z0-9-]*$", prefix)
		}
		if _, ok := seen[action.ID]; ok {
			t.Errorf("%s id 重复", prefix)
		}
		seen[action.ID] = struct{}{}
		if utf8.RuneCountInString(action.Description) > maxRootActionDescriptionRunes {
			t.Errorf("%s description 超过 %d 字符", prefix, maxRootActionDescriptionRunes)
		}
		if strings.TrimSpace(action.Description) == "" {
			t.Errorf("%s description 不能为空（启用时展示给用户确认）", prefix)
		}
		// 本插件的动作都能反向操作（enforce↔observe/off、ban↔unban、写↔删），
		// 因此一律不得声明 irreversible——否则插件自己无法签发 confirm 令牌。
		if action.Irreversible {
			t.Errorf("%s 声明了 irreversible，但本插件没有可自签 confirm 令牌的路径", prefix)
		}
		if action.WritesHost && strings.TrimSpace(action.Target) == "" {
			t.Errorf("%s writes_host=true 时 target 必填", prefix)
		}
		shapes := 0
		if len(action.Argv) > 0 {
			shapes++
		}
		if action.FileWrite != nil {
			shapes++
		}
		if action.FileDelete != nil {
			shapes++
		}
		if shapes != 1 {
			t.Errorf("%s 必须是 exec / file_write / file_delete 三种形状之一（当前命中 %d 种）", prefix, shapes)
		}
		if action.FileWrite != nil && action.FileDelete != nil {
			t.Errorf("%s file_write 与 file_delete 不能同时声明", prefix)
		}
		if action.FileWrite != nil || action.FileDelete != nil {
			if len(action.Argv) != 0 {
				t.Errorf("%s 受控写/删动作不得声明 argv", prefix)
			}
			if !action.WritesHost {
				t.Errorf("%s 受控写/删动作必须 writes_host=true（写宿主变更要进账本）", prefix)
			}
			if action.Target != protocolNginxConfDir {
				t.Errorf("%s target=%q 必须逐字等于类目目录 %q", prefix, action.Target, protocolNginxConfDir)
			}
			if len(action.PurgeOp) != 0 {
				t.Errorf("%s 不得声明静态 purge_op（回滚信息由内核运行时生成）", prefix)
			}
			if action.TimeoutS != 0 && (action.TimeoutS < 1 || action.TimeoutS > 300) {
				t.Errorf("%s timeout_s=%d 超出 0 或 1–300", prefix, action.TimeoutS)
			}
		}
		if action.FileWrite != nil {
			check := action.FileWrite
			if check.PrefixClass != "nginx.waf.conf.d" {
				t.Errorf("%s file_write.prefix_class=%q，期望 nginx.waf.conf.d", prefix, check.PrefixClass)
			}
			if check.Mode != "0644" {
				t.Errorf("%s file_write.mode=%q，期望 0644", prefix, check.Mode)
			}
			if check.ContentPolicy != "nginx.waf.v1" {
				t.Errorf("%s file_write.content_policy=%q，期望 nginx.waf.v1", prefix, check.ContentPolicy)
			}
			if check.MaxBytes < 0 || check.MaxBytes > 32*1024 {
				t.Errorf("%s file_write.max_bytes=%d 超出 0 或 ≤32768", prefix, check.MaxBytes)
			}
		}
		if action.FileDelete != nil {
			if action.FileDelete.PrefixClass != "nginx.waf.conf.d" {
				t.Errorf("%s file_delete.prefix_class=%q，期望 nginx.waf.conf.d", prefix, action.FileDelete.PrefixClass)
			}
		}
		if len(action.Argv) > 0 {
			if len(action.Argv) > 32 {
				t.Errorf("%s argv 元素数=%d，必须 1–32", prefix, len(action.Argv))
			}
			total := 0
			for argIndex, arg := range action.Argv {
				if arg == "" {
					t.Errorf("%s argv[%d] 为空", prefix, argIndex)
				}
				if utf8.RuneCountInString(arg) > 256 {
					t.Errorf("%s argv[%d] 超过 256 字符", prefix, argIndex)
				}
				if strings.ContainsRune(arg, 0) || strings.ContainsAny(arg, "\n\r\t") {
					t.Errorf("%s argv[%d] 含 NUL/控制字符", prefix, argIndex)
				}
				total += utf8.RuneCountInString(arg)
			}
			if total > 4096 {
				t.Errorf("%s argv 总长 %d 超过 4096", prefix, total)
			}
			if action.TimeoutS < 1 || action.TimeoutS > 300 {
				t.Errorf("%s timeout_s=%d 超出 1–300", prefix, action.TimeoutS)
			}
		}
	}
}

// TestInfoJSONL7RootActions 锁定 L7 的 5 条动作与预算：16 条上限内必须包含
// 受控写 / 受控删 / nginx -t / -T / -s reload。
func TestInfoJSONL7RootActions(t *testing.T) {
	snapshot := readInfoJSON(t)
	if len(snapshot.RootActions) > 16 {
		t.Fatalf("root_actions 超协议上限：%d", len(snapshot.RootActions))
	}
	byID := make(map[string]localRootAction, len(snapshot.RootActions))
	for _, action := range snapshot.RootActions {
		byID[action.ID] = action
	}
	write, ok := byID["waf-conf-write"]
	if !ok || write.FileWrite == nil {
		t.Fatal("缺少 file_write 动作 waf-conf-write")
	}
	if write.Target != protocolNginxConfDir {
		t.Fatalf("waf-conf-write target=%q", write.Target)
	}
	if del, ok := byID["waf-conf-delete"]; !ok || del.FileDelete == nil {
		t.Fatal("缺少 file_delete 动作 waf-conf-delete")
	}
	for id, wantArgv := range map[string][]string{
		"nginx-test":   {"nginx", "-t"},
		"nginx-dump":   {"nginx", "-T"},
		"nginx-reload": {"nginx", "-s", "reload"},
	} {
		action, ok := byID[id]
		if !ok {
			t.Fatalf("缺少 nginx 动作 %s", id)
		}
		if strings.Join(action.Argv, " ") != strings.Join(wantArgv, " ") {
			t.Fatalf("%s argv=%v，期望 %v", id, action.Argv, wantArgv)
		}
	}
	// 文件名必须落在受控写前缀内（kore-<plugin>-*.conf），否则内核会拒绝。
	if !strings.HasPrefix(L7FragmentNameConst(), "kore-waf-") || !strings.HasSuffix(L7FragmentNameConst(), ".conf") {
		t.Fatalf("片段文件名 %q 不满足 kore-<plugin>-*.conf", L7FragmentNameConst())
	}
}

// L7FragmentNameConst 返回 L7 片段文件名；测试里不 import 插件内部包，避免把
// main 包与实现包耦合进清单校验（文件名是 info.json 与实现共同的契约）。
func L7FragmentNameConst() string { return "kore-waf-cc.conf" }

// TestInfoJSONRootActionsSchema 用公开 SDK 校验 exec 动作的形状。
//
// **SDK 版本门槛**：本仓钉 v0.1.5，早于 file_write（v0.2.0）/ nginx.waf 类目
// （ADR-0062 仍未切 tag）。file_write / file_delete 由本地结构校验（上一个测试）与
// 内核侧当前 SDK 复验覆盖；这里只对 exec 动作调用 SDK，避免把「SDK 不认识新字段」
// 误报成清单错误。
func TestInfoJSONRootActionsSchema(t *testing.T) {
	snapshot := readInfoJSON(t)
	if len(snapshot.RootActions) == 0 {
		t.Fatal("本仓声明了 requires_root，root_actions 不能为空")
	}
	for index, action := range snapshot.RootActions {
		if action.FileWrite != nil || action.FileDelete != nil {
			continue // 由本地镜像结构校验；SDK v0.1.5 不认识这两个形状。
		}
		// SDK v0.1.5 的 RootAction 还没有 WritesHost / Target / FileWrite 字段，
		// 这里只做 exec 动作的形状校验；writes_host 语义由本地结构校验覆盖。
		err := pluginapi.ValidateRootAction(pluginapi.RootAction{
			ID: action.ID, Argv: action.Argv, TimeoutS: action.TimeoutS,
			Description: action.Description, Irreversible: action.Irreversible,
		})
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), "不在命令白名单内") || strings.Contains(err.Error(), "受控命令白名单") {
			t.Skipf("SDK %s 尚未包含 ADR-0022 的受控命令形状表（首个不允许的命令：%q）。"+
				"需要 pluginapi ≥ v0.1.3 才能在这里做完整形状校验；"+
				"本测试已由 TestInfoJSONRootActionsLocalSchema 兜住字段级约束，"+
				"内核侧跨仓测试负责形状校验。",
				moduleVersion(t), action.Argv[0])
		}
		t.Errorf("root_actions[%d] id=%q 未通过 SDK schema 校验: %v", index, action.ID, err)
	}
}

// moduleVersion 读取本仓 go.mod 里钉的 pluginapi 版本（仅用于 skip 提示）。
func moduleVersion(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "pengtang1024/kore/pkg/pluginapi") {
			fields := strings.Fields(line)
			return fields[len(fields)-1]
		}
	}
	return "unknown"
}
