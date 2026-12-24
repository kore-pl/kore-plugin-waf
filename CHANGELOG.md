# Changelog

## [Unreleased]

## [0.9.1] - 2026-12-24

- 抬 `requires_kore` 上界至 `<0.3.0`，兼容内核 0.2.0；按 RELEASE.md §1 因 `info.json` 改变 dist sha 做 patch bump

## 0.9.0 — 2026-12-01

### 新增（WAF L7 P1 状态规则回读 · task-76）

- `l7.p1Status` / `waf.l7.p1Status` 新增 `rules`（`uaPatterns` / `blockScanners` / `refererAllow`）
  与 `rules_error`：**纯只读**解析已落盘的两份 canonical 片段（`kore-waf-p1-maps.conf` /
  `kore-waf-p1-server.inc`），回读结果与 `p1Enable` 入参逐字一致（顺序与字面量均不变；
  目录扫描前缀从转义 pattern 反解，并用渲染器回渲染逐字校验）。前端据此在加载状态时回填
  表单（用户已改动则不覆盖），刷新/换页后不再丢规则。
- 解析失败只降级、不返回协议错误：两份文件缺失 → `rules` 三个空数组，配对状态仍由 `pair`
  表达；读取失败 / 文件被手工改到不可反解 / 两文件规则不一致 → `rules` 空 + `rules_error`，
  `status` 仍 200。`enabled` 判据不变（仍是四道门），解析失败不改写生效判定。
- 两文件交叉校验：声明面的 `$kore_waf_ua_block` / `$kore_waf_scan_block` map 与执行面的
  对应 `if` 必须同时出现或同时缺席，避免「规则只落一半」被当成完整规则回填。
- **版本 bump 原因**：新增返回字段（向后兼容），按 minor 0.8.2 → 0.9.0；`size_bytes` 随
  `make dist` 实测回填。

### 测试

- 新增 `TestP1StatusRulesAfterEnable`：启用写入后 `p1Status.rules` 与入参逐字一致（含顺序）。
- 新增 `TestP1StatusRulesWhenFilesMissingOrPartial`：文件缺失 / 只有一份时 `rules` 为空数组
  （JSON `[]` 而非 `null`）且 `pair` 正确。
- 新增 `TestP1StatusRulesParseFailureIsNotProtocolError` 与 `TestParseP1RulesErrors`：解析失败
  不崩溃、只降级；覆盖 marker 缺失、非 canonical 指令、坏 pattern、返回码被改、防盗链不成对、
  两文件不一致。
- 新增 `TestP1StatusRulesWithoutChannel`：root 通道缺失时规则仍可从磁盘只读回读。
- `GOWORK=off go test -count=1 ./...` 全绿；`make dist` 连跑两次 sha256 一致。

## 0.8.2 — 2026-12-01

### 修复（G-33 A3 可用性文案 · task-71）

- 4 条 `E_INVALID` 文案改成可操作句子，满足 kore `scripts/usability-check.sh` 的 A3 判据
  （`invalid("…")` 字面量 ≥8 字且含「请/应/需/例/如」）。只改文案，不改校验逻辑、不加 pending 豁免：
  - `params 必须是 JSON 对象` → `请把 params 写成 JSON 对象，不要传数组、字符串或数字`
  - `params 解析失败: <原因>` → `请检查 params 的字段名与取值（解析失败: <原因>）`
  - `rule_id 不得包含控制字符` → `请去掉 rule_id 中的换行、制表符等控制字符后重试`
  - `缺少必填参数 mode，可选：on / detection / off` → `缺少必填参数 mode，请传 on / detection / off 之一`
- **版本 bump 原因**：`info.json` / `manifest.json` 的 `version` 变化会改变 dist sha
  （RELEASE §1：同一 `id@version` 只允许一个 sha），按 patch 0.8.1 → 0.8.2；无能力面变化。

### 测试

- 新增 `TestInvalidMessagesActionable`：锁定上述 4 条文案的 A3 判据（≥8 字且含 请/应/需/例/如），
  文案被改回不可操作时先红，避免门禁回归。
- `GOWORK=off go test -count=1 ./...` 全绿；`make dist` 连跑两次 sha256 一致。

## 0.8.1 — 2026-12-01

### 修复（WAF L7 P1 · task-63 真机 E2E 收敛）

- **P0-2 覆盖度判据按真机事实重写**：`nginx -T` 对同一被 include 文件只输出 **1 段**（nginx
  1.22.1 真机实测），原判据把 `.inc` 段数当 include 次数——2 个 site server 会误报 `2/1`，
  第 3 道门返回 `E_UNSUPPORTED`，有 ≥2 个 vhost 的部署上 P1 完全不可启用。现改为：
  `coverage.expected` = site 管理 vhost 的 `server {` 块数，`coverage.actual` = 这些 vhost 段内
  `include /etc/nginx/conf.d/kore-waf-*.inc;` 行数；`.inc` 段数降为
  `coverage.inc_sections` 辅助字段，不参与 `matched` 判据。手写 vhost（非 `kore-site-*.conf`）
  的 include 不计入覆盖度，避免把非 site 管理的 server 算进来。
- **P2-1**：`p1Status` 检测到重复 `$kore_waf_*` map 定义时给出 `error_code=E_CONFLICT`
  （此前只写在 `summary`，UI 无法按错误码渲染冲突）。
- **P2-3**：坏配置（`nginx -T` exit≠0）的 `p1Status` 由 `E_UNSUPPORTED` 改为 `E_UPSTREAM`，
  与 `p1Enable` 第 2 道门（`nginx -t` exit≠0 → `E_UPSTREAM`）统一；「site 未升级 / 未重渲染」
  仍是 `E_UNSUPPORTED`，调用方可区分「宿主配置坏」与「site 覆盖缺口」。
- **P2-4**：回滚时对「操作前不存在且本次未落盘」的片段不再执行删除。此前对从未存在的
  `.inc` 删除会被通用扩展名校验拒绝，导致 `reverted=false`，误导为「有残留未还原」。现在先
  探测存在性，不存在即视为已还原，步骤 detail 标 `never_existed`。
- **版本 bump 原因**：`info.json` / `manifest.json` 的 `version` 变化会改变 dist sha
  （RELEASE §1：同一 `id@version` 只允许一个 sha），按 patch 0.8.0 → 0.8.1；无能力面变化。

### 测试

- 覆盖度矩阵：2/2 PASS、2/1 FAIL、0/2 FAIL；解析回归断言「2 个 site server 各 1 行 include +
  同一 `.inc` 只有 1 段」判 2/2，并断言手写 vhost 的 include 不计入覆盖度。
- `p1Enable` 新增 ≥2 server 端到端正例（2/2 通过第 3 道门并 reload）；`p1Status` 新增 2 server
  生效正例。
- 新增重复 map `E_CONFLICT`、坏配置 `p1Status` / 第 2 道门同码 `E_UPSTREAM`、以及「从未存在
  文件回滚 `reverted=true` + `never_existed` 且不发删除动作」用例。
- 原有四道门失败 / 回滚顺序断言全部保留；其中两处回滚调用序列按 P2-4 语义更新（不再对从未
  落盘的文件发删除）。

## 0.8.0 — 2026-11-30

### 新增（WAF L7 P1 后端 · UA 黑名单 / 目录扫描 / 防盗链）

- **`l7.p1Status` / `l7.p1Enable` / `l7.p1Disable`（同时接受 `waf.l7.p1*`）**：把 P1 三条规则拆成
  两文件事务（ADR-0068 §3.3 / §3.4）——声明面 `kore-waf-p1-maps.conf`（http 上下文，内容策略
  `nginx.waf.v2`：只允许受限 `map`，把 UA / request_uri 折叠成 0/1）与执行面
  `kore-waf-p1-server.inc`（server 上下文，内容策略 `nginx.waf.server.v1`：只允许
  `valid_referers` + `if ($布尔) { return 403|444; }`，由 site 在每个 `server {}` 内固定
  include）。`p1Enable` 参数：`uaPatterns`（K-RE pattern）、`blockScanners`（URI 前缀，如
  `/.git/`）、`refererAllow`（防盗链域名）；三者不能全空，且防盗链不能单独启用（声明面必须
  至少有一个 map 块）。
- **四道门（顺序不可省）**：写两文件（声明面先写、执行面后写的惰性顺序）→ `nginx -t` 语法门 →
  `nginx -T` 生效性 + 唯一性 + 覆盖度门（两个 marker 都在；每个 `$kore_waf_*` 的 map 定义恰好
  1 次；`.inc` 的 dump 段数 == site vhost `server {` 块数）→ `nginx -s reload`。任一门失败按
  「执行面 → 声明面」逆序还原 → 再 `nginx -t` 复核 → **不 reload**；结果用
  `reverted` / `config_valid` / `verified` 三个字段分别报告（不再用单一 `rolled_back` 混表
  「回滚动作是否完成」与「回滚后配置是否合法」）。
- **`p1Status`**：`pair`（`both` / `declaration_only` / `server_only` / `none`）、两文件存在性 /
  大小 / sha256 / marker、`nginx -T` 的两 marker、`coverage`（期望/实际）、是否 `enabled` 与
  一句话 `summary`；通道缺失 / nginx 缺失 / `-T` 失败都只降级字段，不把只读查询变成协议错误。
- **`p1Disable`**：先删执行面（停止拦截）再删声明面（避免未定义变量）→ `-t` → `-T` 复核两
  marker 归零 → reload；两文件本就不存在时幂等成功且不执行任何提权动作；任一门失败写回两文件。
- **`info.json` 新增 4 条 root action**：`waf-p1-maps-write` / `waf-p1-maps-delete`（类目
  `nginx.waf.p1.d`，内容策略 `nginx.waf.v2`）与 `waf-p1-server-write` / `waf-p1-server-delete`
  （类目 `nginx.waf.server.d`，内容策略 `nginx.waf.server.v1`），均 `target=/etc/nginx/conf.d/`。
- **`root_actions` 预算 16→20**：ADR-0068 lead 裁决（2026-11-30，task-57 卡点；内核卡
  `rootcap-20` 同步 `registry/validate.go`、`pluginapitest.MaxRootActions` 与
  `PLUGIN-PROTOCOL §3.1.3`）。`requires_kore` 抬到 `>=0.1.15 <0.2.0`：0.1.15 才含三个新类目 /
  三个新策略，且上限仍为 16 的旧内核会在安装期以 `E_INVALID` 拒装。
- 版本 bump 原因：新增方法 + 4 条 root action + `info.json` / `manifest.json` 内容变化会改变
  dist sha 与能力面，属 feat → minor（0.7.2 → 0.8.0）。

### 测试

- 新增 `internal/wafop/p1_test.go`：两份 canonical 渲染逐字断言；K-RE / 目录前缀 / 防盗链域名的
  反例矩阵；假 runner 覆盖四道门每一道失败与回滚顺序（先执行面后声明面、回滚后 `-t` 复核、
  **不 reload**）；唯一性（重复 map 变量）/ 覆盖度（2 个 server 块 vs 1 段 include）失败；
  参数 / confirm / 通道缺失不碰宿主；`status` 四种 pair 与启用判据；`disable` 顺序、幂等与
  三类失败写回。
- 涟漪：`tests/e2e` 声明方法数 15→18 并补 3 个 P1 方法；`rootactions_schema_test.go` 的
  `root_actions` 本地断言改为 20 条（协议上限由 lead 裁决 16→20），保留「21 条被拒」反例，
  并给 file_write / file_delete 增加按动作 id 的类目/策略契约表。
- 残余风险：本仓仍钉 SDK v0.1.5（不含 `nginx.waf.v2` / `nginx.waf.server.v1` 与新类目常量），
  P1 的类目 / 策略 / 文件名以字符串字面量声明；clean clone 需随 pluginapi 发布后升级依赖，
  并由内核侧复验类目与策略。

## 0.7.2 — 2026-11-30

### 修复（生态口径对齐）

- **`requires_kore` 上界对齐 24 仓生态口径 `<0.2.0`**：0.7.1 的上界写成 `<0.5.0`，与其余 23 个插件仓
  既有的 `>=0.1.x <0.2.0` 不一致；kore 0.1.14 是**非破坏性扩展**，按 G-14 仍落在 `<0.2.0` 内。
  本次 `info.json` / `manifest.json` 同步写 `>=0.1.14 <0.2.0`，下界不变（L7 受控写类目
  `nginx.waf.conf.d` / 内容策略 `nginx.waf.v1` 自内核 0.1.14 起提供）。
- **版本 bump 原因**：`info.json` / `manifest.json` 的 `version` 与 `requires_kore` 变化会改变
  dist 包 sha（RELEASE §1：同一 `id@version` 只允许一个 sha，任何改变 dist sha 的改动必须 bump），
  按 patch 0.7.1 → 0.7.2；无代码 / 能力面变化，L7 与 L3/L4 行为与 0.7.1 一致。

## 0.7.1 — 2026-11-30

### 修复（协议兼容声明）

- **`requires_kore` 下界订正为 `>=0.1.14`**：0.7.0 的 L7 CC 防护使用受控写类目
  `nginx.waf.conf.d` 与内容策略 `nginx.waf.v1`（ADR-0062），二者自内核 **0.1.14** 起才在
  `pkg/pluginapi` 提供；旧声明 `>=0.1.1 <0.2.0` 会让插件装到 0.1.1–0.1.13 的内核上，运行时才在
  受控写校验处失败（类目未知 / `E_INVALID`）。本次把下界抬到 `>=0.1.14`，上界按本轮发布窗口
  写 `<0.5.0`（G-14：声明必须与真实依赖的原语版本一致）。
- **版本 bump 原因**：`info.json` / `manifest.json` 的 `version` 与 `requires_kore` 变化会改变
  dist 包 sha（RELEASE §1：任何改变 dist sha 的改动必须 bump），按 patch 0.7.0 → 0.7.1；
  无代码 / 能力面变化，L7 与 L3/L4 行为与 0.7.0 一致。

## 0.7.0 — 2026-11-30

### 新增（L7 CC 防护后端 · P0）

- **`l7.status` / `l7.enable` / `l7.disable`（同时接受 `waf.l7.*`）**：把全站 CC 限速落到站点 nginx。`l7.enable` 按 `rate 1..1000`（必填）、`burst 1..1000`（可选）、`status 429|503`（缺省 503）渲染 `kore-waf-cc.conf`，经受控写类目 `nginx.waf.conf.d`（内容策略 `nginx.waf.v1`，ADR-0062）写 `/etc/nginx/conf.d/`，随后依次过 `nginx -t`（语法门）→ `nginx -T` 的 dump 里必须出现 `kore-waf-cc`（生效性门）→ `nginx -s reload`；任一步失败按进入前的片段内容回滚（原来没有就受控删除），运行中的 nginx 保持旧配置。`l7.disable` 受控删片段 + `-t` + reload，失败写回；片段本不存在时幂等成功。`l7.status` 报片段存在性 / sha256 / marker / 参数 + `nginx -T` 是否含 `kore-waf-cc` + `enabled`（片段存在且 dump 含 marker 才算真正生效）。
- **`info.json` 新增 5 条 root action**：`waf-conf-write`（file_write / `nginx.waf.conf.d` / target `/etc/nginx/conf.d/`）、`waf-conf-delete`（file_delete 同类别）、`nginx-test` / `nginx-dump` / `nginx-reload`（`nginx -t` / `-T` / `-s reload`，ADR-0022 既有形状，不改内核）。
- **root action 预算整理**：协议 `root_actions` 上限 16 条，原 14 条 + L7 5 条会超限。把 4 条 nft 初始化动作（`nft-init-table` / `-set4` / `-set6` / `-chain`）合并为 1 条 `nft-init` 批处理语句（nft 语句逐字不变、只改调用粒度；nft 对同定义对象 `add` 幂等，1.1.6 私有 netns 实测），总数 16 条。nft 规则、集合、阈值与模式逻辑零改动。
- **能力声明**：`method_capabilities` 增 `waf.l7.status`（`system:read`）、`waf.l7.enable` / `waf.l7.disable`（`system:admin`，方法内强制 `confirm=true`）；`requires_kore` 下界抬到 `>=0.1.1`（file_write / file_delete 通道）。
- **文档**：README 与 `docs/DETAIL.md` 增 L7 方法 / 门顺序 / 回滚口径，并订正 `depth_level` 与 root action 数量；七语言 DETAIL 未同步（残余风险见验收报告）。

### 测试

- 新增 `internal/wafop/l7_test.go`：渲染正 / 反例、参数越界与缺 confirm、启用四步顺序、`-t` / 生效性门 / reload 三类失败回滚、关闭顺序与幂等、状态降级；全部用假 L7 通道 + 内存文件系统，不启真实 nginx、不碰宿主。
- 涟漪：`tests/e2e` 的声明方法数 12→15 并补 L7 调用；`rootactions_schema_test.go` 增 file_write / file_delete 本地镜像校验（本仓 SDK v0.1.5 早于新字段发布，内核侧另用当前 SDK 复验）。
- 版本 bump 原因：新增方法 + root action + info.json 内容变化会改变 dist sha 与能力面，属 feat → minor（0.6.0 → 0.7.0）。

## 0.6.0 — 2026-11-30

### 新增（深度等级升级 · production）

- **basic → production**：证据驱动升级，非仅改字段。本轮新建 `tests/boundary/` 四类边界用例并逐个真跑：`异常输入`（空/超长/非法字符规则字段、畸形 JSON、超范围 ttl/limit、未知方法）、`并发`（多 goroutine 并发读写 status/rules/logs/bans 与拒绝路径，`-race` 无数据竞争）、`权限`（注入非 root 主体，敏感方法 ban/unban/rule.* 返回 `E_NEED_ROOT` 且提示含 `kored`；关闭防护未带 confirm 返回 `E_UNAUTHORIZED`）、`资源耗尽`（超大规则文件按 fail-closed 跳过、封禁条数上限、重复条目幂等）。边界用例为 mock 环境、非真机，只用注入的文件系统 / root-action 通道覆盖插件自身的判定路径，不声称验证真实 nftables / 真实用户权限；`tests/fault/` 四类（kill-9 / 超时 / 磁盘满 / cgroup 超限）此前已齐，本轮复核仍全部通过。
- 版本 bump 原因：深度等级从 basic 升 production 属能力级提升（RELEASE §1 feat → minor，0.x 主版本不动），且 `info.json` / `manifest.json` 改动会改变 dist 包 sha（§1/§0 同一 id@version 只允许一个 sha），按 minor 从 0.5.4 递增到 0.6.0。

## 0.5.4 — 2026-11-26

### 修复（安全正确性 · 规则复活）

- **显式 `waf.rule.remove` 真删 registry**：此前 `applyRuleRemove` 只删 nft 数据面规则、保留进程内 registry 条目，用户删除自定义规则后再启停任意内置规则会触发 `rebuildChain` 从 registry 重放，把已删规则重新装回（防护策略与用户意图不符）。现按现成形参分流：显式 remove 成功后 `forgetCustom(name)` 清 registry（之后 `rule.toggle enabled=true` 报 `E_INVALID` 未知自定义规则）；内置规则的 toggle off 仍保留 registry，`toggle on` 可原 expr 恢复。
- **回归断言**：`tests/e2e/rule_e2e_test.go` 在 remove→内置 toggle off/on 后，用独立 `nft -j` 回读断言链里不含已删规则，并断言再次 toggle on 返回 `E_INVALID`。真机（私有 netns + nftables 1.1.6）修复前复现复活、修复后不复活均有证据。
- 版本 bump 原因：二进制行为变更会改变 dist 包 sha；同一 `id@version` 只允许一个 sha（RELEASE §1），按 patch 递增。

## 0.5.3 — 2026-11-26

### 修复（文案 / 易用性）

- **参数对象错误文案**：`decodeStrict` 的 `缺少必填参数对象` 改为 `请传入参数对象 params（不能为空或 null）`，满足 G-33 A3「invalid 文案给可操作提示」；仅改错误提示字面量，不改校验逻辑与协议。
- 版本 bump 原因：文案改动会改变二进制与 dist 包 sha；同一 `id@version` 只允许一个 sha（RELEASE §1），按 patch 递增。

## 0.5.2 — 2026-11-25

### 新增（开源工程标准化）

- **文档本地化**：新增 `locale/zh.json` 与 `en/es/fr/de/ru/pt.json` 七语言元数据，以及 `docs/DETAIL.md` 与六个忠实译文；README 顶部加七语言切换行（简体中文优先、指向 DETAIL 文档），三者一一对应、无死链，全部 JSON 通过语法校验。仅 zh/en/es/fr/de/ru/pt 七种语言，无日语与 `ja` 文件。
- **贡献与分支模型**：`CONTRIBUTING.md` 增补 Git Flow 分支模型（main/develop 长期分支、feature/fix/release/hotfix 短期分支 kebab-case 命名、release/hotfix 双向 `--no-ff` 合流、不 force push / rebase / push 分支）与 SSH 签名 tag 约定。
- **安全基础设施**：新增 `.github/dependabot.yml`（gomod / github-actions / npm，每周）与 `.github/CODEOWNERS`（`* @kore-pl`）；通过 `gh api` 开启 vulnerability-alerts / automated-security-fixes / secret scanning / push protection 并回读核验（开不了的功能如实报告）。
- **社区提示**：README 开源区新增中文自然的 ⭐ Star 求取提示。
- 版本 bump 原因：本轮为纯文档 / 工程化变更，不改运行时行为、`info.json` 版本与 dist 包体内容；按 patch 递增并打签名 tag `v0.5.2`，历史 tag 不动、不推送。

## 0.5.1 — 2026-11-25

### 修复（文案 / 发版一致性）

- **等级参数错误文案**：`level=xxx 非法` 补「请传 loose / standard / strict 之一（不传按 standard）」，
  满足 G-33 A3「invalid 文案给可操作提示」。
- 版本 bump 原因：0.5.0 的 dist 已按上一提交打包，文案改动会改变二进制与包 sha；
  同一 `id@version` 只允许一个 sha（RELEASE §1），因此按 patch 递增重打。

## 0.5.0 — 2026-11-25

### 新增（防护等级 · 对标宝塔/1Panel 的 WAF 等级与规则可见可管）

- **`waf.toggle.level`：宽松 / 标准 / 严格 三档防护等级**。等级在**同一模式**下调整内置防护覆盖面：
  `loose` 只留封禁名单 2 条、`standard` 现有 4 条、`strict` 追加 `ct state invalid counter drop`
  与 SSH 暴破限速（`tcp dport 22`，每源 10/min 突发 20），共 6 条。
  **不新增 root 动作**（协议单插件上限 16 条已用满）：等级复用 `nft-add-rule` / `nft-delete-rule`，
  仍是同一条受控通道 + 同一条审计链（ADR-0018 / ADR-0022）。
- **`waf.status.level` / `waf.toggle.level` 从链上回读推断**：先按规则名，其次按规则特征 token，
  最后按条数 2/4/6 兜底——等级是数据面事实而非配置值，插件或内核重启后不会与事实漂移。
- **切模式沿用当前等级**：`waf.toggle` 不带 `level` 时不改变等级；`off` 清链后等级归零，重新开启按标准。

### 修复（规则重建的形态丢失）

- **拦截模式重建会悄悄降级成只记录**：`waf.rule.toggle` 的 `rebuildChain` 固定使用观察模式 token
  （`counter log`），在 `enforce` 模式下停用/启用任一内置规则都会把整链变成只记录——现在按**当前模式与
  等级**重装（模式/等级由最近一次成功下发记录，缺失时从链回读推断）。
- **内置规则模板参数残缺**：`builtinRules` 的 `syn-rate` / `conn-rate` token 缺 `meter ... limit rate`
  与 `ct count over N` 参数，重建后会把「限速规则」装成全量日志规则；本次按 `info.json` 的 argv 逐 token 对齐，
  并补 `EnforceTokens`（拦截模式 drop / 观察模式 log）。
- **`ct count` 链识别补老形态**：除 `"ct count"` 对象，也接受摊平成 `ct` / `count` 两个 token 的输出，
  避免内建规则在某些 nft 版本上回读不出名字（等级判定与宽松降级依赖该识别）。

### 测试

- 新增 `internal/wafop/level_test.go`：等级归一与非法值、`LevelFromChain` 表驱动（含自定义规则不干扰）、
  严格 / 宽松真实下发路径（6 / 2 条 + 回读校验 + `nft-add-rule` / `nft-delete-rule` 调用）、
  切模式沿用等级、`waf.status` 报告等级。
- `fakeNft` 改为按 token 渲染 `nft -j` 规则结构（此前只有 verdict，等级与内置识别无从测起），
  并模拟 `nft-add-rule` / `nft-delete-rule`；幂等断言从「回读次数」改为「不得再下发写动作」。

## 0.4.5 — 2026-11-24

### 元数据（depth_level 校正，非功能变更）

- **`depth_level` 由 `production` 回落到 `basic`**（`info.json`，依据 `PLUGIN-CATALOG.md` §6.1 升级判据）：
  升 `production` 需**两条都满足**——①边界用例覆盖（异常输入 / 并发 / 权限不足 / 资源耗尽各 ≥1 例并进 CI）
  ②故障注入通过。本仓 `tests/fault/` 四类故障注入真实 PASS（②达成），但 `tests/boundary/` 不存在、
  `grep -rn "t.Parallel" tests/` 0 命中，①无证据 → 原 `production` 属单维度达标的**过度声明**，
  索引的 `basic` 才是正确值。
- **不是降级缺陷**：零代码变更，`nft` 命令面 / 规则链 / 故障矩阵均未改；边界用例与高级配置延 v1.1。
- 版本 bump 原因：`info.json` 在 dist 包体内，改元数据即改变包 sha，必须 bump（RELEASE §1）。

## 0.4.4 — 2026-11-23

### 修复（真机 e2e 抓出的 P1 / P3）

- **P1 · `waf.rules.chain` 恒为 `null`**：`internal/wafop/types.go` 声明了 `Chain []ChainRule`，
  但 `ListRules` 从不赋值，`waf.rules` 的 `chain` 永远返回空——UI 拿到空数组后走 `nft.rules`
  降级分支，「内置」徽标与内置行的删除按钮禁用**永不生效**（用户看不到哪条是内置的，点了才被后端 400 拦）。
  现在 `ListRules` 接受可选 root-action 通道并回读 `kore_waf input` 链，`chain[]` 带 `builtin` 布尔
  （内置 4 条用既有特征识别：`@banned4` / `@banned6` / `kore_syn4` / `ct count`）。
  **复用** 0.4.3 修好的三层解析 `parseChainRules`（`rule.comment` → `expr[].comment` → 特征识别），
  没有第二套解析实现；`nft.rules[]` 降级字段保留，老路径不受影响。
  chain 与引擎解耦：宿主没装 WAF 引擎时照样有值；数据面不可用时降级为空数组而不是打挂引擎规则集。
- **P3 · 回读链里自定义规则 `expr` 为空串**：`rule.add` / `rule.remove` / `rule.toggle` 返回的
  `chain[]` 中自定义规则只有 name/action，`expr` 是 `""`（前端显示空白行）。现在按 nft `-j` 的
  `expr[]` 反解出可读匹配条件（`ip saddr 10.20.0.0/16`、`tcp dport 8443`、`tcp dport { 80, 443 }`），
  支持 payload 匹配 / `ct count over N` / 集合 / CIDR；认不出的结构以 `raw:{...}` 保留原文，
  **绝不返回空串**；新增 `expr_tokens`（原始 token 数）便于核对是否完整反解。
- 测试：用本机 nft 1.1.6 在私有 netns（`unshare -rn`）采集的真实 `nft -j list table inet kore_waf`
  输出做 fixture（`internal/wafop/testdata/nft-list-116-mixed.json`：4 条内置 + 2 条自定义），
  断言 `chain` 长度 == nft 规则数、内置 4 条 `builtin=true`、自定义规则 `expr` 非空且带 token 数。

## 0.4.3 — 2026-11-23

### 修复（已发版缺陷）

- **nft JSON comment 解析**：`nft -j list table` 在 nft 1.1.x 上把 `comment "kore-rule-<name>"`
  放在 **rule 对象顶层**（`"comment":"kore-rule-x"`），0.4.1/0.4.2 只扫 `expr[]`，导致
  `waf.rules.chain` 恒为空、`waf.rule.add` 写后回读必失败并回滚——**已发版功能「新增规则」在 nft 1.1.x 上 100% 失败**。
  现在三层兜底：① `rule.comment` ② `expr[].comment` ③ 都没有视为非 kore 规则跳过；
  动作识别改为「键存在即动作」（nft 用 `null` 表示 drop/accept）。
- **内置规则识别**：4 条内置规则没有 comment，改用 expr 特征（`@banned4` / `@banned6` / `kore_syn4` / `ct count`）
  识别并标 `builtin=true`，UI 才能同时列出内置与自定义规则。
- **静默空兜底**：JSON 里有规则对象、却一条 kore 规则都没解析出来时返回 `E_UPSTREAM` 并附原始输出片段，
  不再静默当成「没有规则」。
- 测试：用本机 nft 1.1.6 的**真实 `-j` 输出**做 fixture（`internal/wafop/testdata/nft-list-116*.json`），
  覆盖内置+自定义混合、只有内置、comment 缺失、非目标 chain、空表、解析兜底。

# Changelog

## 0.4.2 (2026-11-23)

- test: 新增 `TestMethodCapabilitiesCoverBusinessVerbs`（method_capabilities 一致性表：声明 ⊆ 实现、反向断言、条数相等、取值在允许能力集合内、info/manifest 版本一致），满足 PLUGIN-MATURITY §3.5 #12
- 说明：0.4.1（`201635ab…` / 2934045）发布进行中、**作废不改**；测试会改变 dist，故按 RELEASE §0 升 0.4.2


## 0.4.1 (2026-11-23)

- build(deps): `pluginapi v0.1.3 → v0.1.5`（v0.1.5 含 ADR-0022 增补的两条 nft 受控形状）；**干净依赖下 `TestInfoJSONRootActionsSchema` 与 `TestMethodCapabilitiesCoverBusinessVerbs` 真绿**（不再依赖本地 replace）
- test: 补 `toggle 幂等`、`回读不一致触发回滚`、`内置 toggle 允许` 三条用例（过渡期已在本地 replace 下验证，本版在 v0.1.5 真模块下复核）
- 说明：0.4.0 未发版（tag/release 均未创建），直接以 0.4.1 发布；require 变化必然改变 dist sha，符合 RELEASE §0
- 已知：`size_bytes` 与包体实际字节数可能差 1–2 字节（Makefile 固定点问题，另行系统性修复；本版如实记录、不改 description 凑数）


## 0.4.0 (2026-11-23)

- feat(protocol): 新增 `waf.rule.add` / `waf.rule.remove` / `waf.rule.toggle`——在 kore 自有 `table inet kore_waf` 的 input 链上增删/启停规则；参数 `{name, expr, action, enabled}`，结果回带写后回读的 `chain[]`
- feat(protocol): `waf.rules` 增 `chain[]: {name, expr, action, enabled, builtin, handle}`，内置 4 条基础防护 `builtin=true`
- feat(safety): expr 只接受受控匹配器白名单（`ip saddr` / `ip6 saddr` / `tcp dport` / `udp dport` / `ct state` / `tcp flags syn`），值逐项校验；其余 `E_UNSUPPORTED` + hint（含 `; flush ruleset` / `include` / 任意 nft 语法）
- feat(safety): 每条规则带 `comment kore-rule-<name>`，写后 `nft -j list` 回读比对；不一致返回 `E_UPSTREAM` 并回滚（按 comment 反查 handle 删除）
- feat(safety): 内置 4 条规则不可删除（`E_INVALID`「内置规则只能停用不能删除」），只能 toggle；toggle 幂等
- feat(protocol): 新增 root_actions `nft-add-rule`（固定头 + 受控表达式追加，≤28 token、单语句）与 `nft-delete-rule`（handle 正整数），形状由内核 RootCommandPolicies（ADR-0022 增补）二次兜底
- test: 白名单/注入拒绝、内置删除拒绝、action 仅 drop|accept、name 收紧、回读/回滚路径
- **依赖**：内核形状在 kore `48a9bbe`；插件 `go.mod` 仍 require `pluginapi v0.1.3`，待 SDK 发布含新形状的版本后 `TestInfoJSONRootActionsSchema` 才能在干净依赖下通过（本地以 replace 指向 kore 工作树验证全绿）


## 0.3.1 (2026-11-23)

### Changed

- 提升为 `production` 深度等级（故障注入测试已覆盖）

## 0.3.0 (2026-11-23)

从「引擎无关管理」升级为**真实 nft 数据面**（L1.5 → L2 方向），并删除危险的 `sed` 写入口。

- feat: **nft 数据面**——kore 自有 `table inet kore_waf`（`banned4`/`banned6` 封禁集合 + 挂在 input 的 base chain），
  基础防护四条规则：封禁集合 drop、IPv6 封禁、SYN 高频扫描限速（每源 60/s 突发 120）、单 IP 并发连接上限 200
- feat: `waf.toggle {mode: observe|enforce|off}` 重写——模式 = **规则集形态**：observe 只 `counter log` 不阻断，
  enforce `counter drop`，off 清链（保留表与封禁名单）；下发后**回读校验**模式与规则条数，不一致 `applied=false`
- feat: `waf.ban {ip, ttl_s?, reason?}` / `waf.unban {ip}` / `waf.bans {limit?}`——IP/CIDR 封禁走 nft 集合，
  临时封禁用集合 `timeout` 标志；全部幂等（重复封禁、解封不存在元素都不报错），写入后回读确认
- feat: `waf.status` 增 `backend{tool,available,channel,table,chain,present,mode,banned_count,rules_count}`——
  引擎平面（只读探测）与数据面（可写）分开报；`waf.rules` 增 `nft{...rules,bans}` 展示真实规则与计数器
- **fix(security)**: 删除 `modsec-set-mode`（`/bin/sed -i` 改模式文件）与 `nginx-reload` 两个 root 动作。
  前者以 root 执行「任意 sed 表达式 + 任意文件路径」= 任意文件写，审计也看不出改了什么；
  引擎模式现在只做只读展示。对应内核侧 ADR-0022（命令 + 子命令 + 参数形状三级校验）
- feat: `info.json` 改为 **12 条 nft root_actions**（init table/set4/set6/chain、mode observe/enforce、flush、
  ban4/ban6、unban4/unban6、list），全部 `irreversible:false`（都能反向操作）；`method_capabilities`
  补全 7 个业务方法（读 `system:read`，`ban`/`unban`/`toggle`/`config.set` 为 `system:admin`）
- refactor: `RootActionFunc` 返回结构化 `RootActionOutput{stdout,stderr,exit_code}`——退出码非 0 是命令结果而非
  协议错误，`waf.toggle` 能据此区分「对象不存在」「语法不支持」「权限拒绝」
- test: nft 假后端（有状态）+ 真实 `nft -j` 输出 fixture（隔离 netns 采集）+ 方法面契约；故障注入四类覆盖新方法
- build: 版本 0.2.0 → 0.3.0（feat + 破坏性方法语义变更 → minor）
- deps: **需要内核/SDK 侧的受控命令形状表（ADR-0022），即 `pkg/pluginapi ≥ v0.1.3`**。本仓 `go.mod` 当前钉
  `v0.1.2`，该版本的白名单只有旧的 8 个命令，因此 `TestInfoJSONRootActionsSchema`（读 info.json 的 12 条
  `root_actions` 调 `ValidateRootAction`）会**显式 skip** 并打印需要的版本；`v0.1.3` 发布后把 require 升上去，
  该测试自动转为真跑。SDK 版本未跟上期间，清单的字段级约束由 `TestInfoJSONRootActionsLocalSchema` 兜底，
  形状校验由内核侧 `pkg/pluginapi` 的 nft 形状夹具覆盖。内核侧若尚未包含形状表（即提交晚于
  `kore@f086312`），插件启用时 `nft-*` 动作会以 `E_INVALID` 被拒——此时插件按降级矩阵返回
  「数据面不可用 + hint」，不会静默成功。

**已验证 / 未验证（诚实披露）**：真实 nft（1.1.6）在 `unshare -rn` 隔离 netns 里按 info.json 的声明 argv 跑通
建表/集合/链 → 封禁（v4/v6/超时）→ enforce/observe 切换 → 解封 → 清链 → JSON 快照，宿主
`nft list ruleset` / `iptables -S` / `ufw status` 前后 sha256 一致；未在真 root kored 下完成端到端（本会话非 root），
`ipset` 后端未实现（本机无 ipset 二进制），引擎平面仍无运行中的真实引擎。详见 README §8。

## 0.2.0 (2026-11-23)

去 noop：从「结构化占位」升级为**引擎无关 + 可降级**的真实 WAF 管理（L1.5）。

- feat: `waf.status` 检测 modsecurity / naxsi / coraza / crowdsec（配置文件、模块文件、`nginx -V`、`cscli version` 多证据），返回 `available/engine/version/rules_count/mode/error_code/hint/probed`；无引擎时 `available=false` + `E_UNSUPPORTED` + 安装建议，不报协议错误
- feat: `waf.rules` 扫描 `/etc/modsecurity/*.conf`、`/usr/share/modsecurity-crs/rules/*.conf`、naxsi `MainRule/BasicRule`、`cscli scenarios list -o json`；统计 `SecRule` 指令行（行首缩进正确计数，注释/`SecAction` 不计）
- feat: `waf.logs` 只读日志尾部（默认 1 MiB，64 KiB–8 MiB 可配），解析 ModSecurity 错误日志、审计日志 A/B/H/Z 分节、NAXSI_FMT/EXLOG、JSON 行；支持 `since`（1h/30m/7d/RFC3339）、`rule_id` 过滤，上限 200 条
- feat: `waf.toggle` 切换 `on/detection/off`：`mode=off` 强制 `confirm=true`；无 root 通道返回 `E_NEED_ROOT` + hint；经 ADR-0018 root-action 通道写入模式文件并**回读校验**、reload nginx，任何一步失败 `applied=false` 不谎报
- feat: 模式文件安全护栏（必须存在、≤64 KiB、内容含 `SecRuleEngine`，防止误指 `/etc/passwd` 被 sed 覆盖）；`sed -i.bak` 保留上一版
- feat: `waf.config.get/set` 配置契约（engine/rules_dirs/log_paths/mode_config_path/max_log_bytes），0600 原子写、逐字段 `file > env > default`、保存即热生效（`restart_required=false`）；兼容 `KORE_WAF_*` 与历史 `KORE_WAF_RULES_ROOT`
- feat: `info.json` 声明 `requires_root: true` + `root_actions`（`modsec-set-mode` / `nginx-reload`）与方法级 capability（读方法 `system:read`，`toggle`/`config.set` 为 `system:admin`）
- feat: 故障注入扩到生产级四类（kill / timeout / disk / cgroup），四个方法逐一注入；新增构造真实文件布局的端到端验证（env → config → 检测 → 规则 → 日志）
- refactor: `waf.blockLog` 更名为 `waf.logs`，保留 `blockLog` 兼容别名；规则/日志参数改为严格解码（未知字段 `E_INVALID`）
- build: 版本 0.1.1 → 0.2.0（feat → minor）

**已验证 / 未验证（诚实披露）**：本机无任何运行中的 WAF 引擎，检测与解析用构造文件 + 上游 OWASP CRS 真实规则文件验证
（缩进感知口径 187 条，与独立 grep 逐文件一致）；docker 拉取 modsecurity 镜像失败，未获得真实发行版布局证据；
`waf.toggle` 成功路径未在真 root + 真引擎下验证（本机非 root、polkit 拒绝 `systemd-run --uid=0`）。详见 README §8。

## 0.1.1 (2026-11-23)

- build: 位级可复现打包（stage chmod + tar --mode 归一、size_bytes 收敛），二进制改嵌 manifest.json，消除同版本 sha 漂移

## 0.1.0 (2026-11-22)

- feat: 新建 waf 插件骨架（M5 批3，depth_level=basic），复用 kore.plugin.v1 握手与会话循环
- feat: waf.rules / waf.blockLog 方法级参数校验与结构化占位结果，rule_id 限 WAF-0000 格式、limit 上限 1000 防 DoS，不接 ModSecurity/nginx 模块
- feat: 基础故障注入测试（kill -9 / 超时），验证方法级错误返回；会话测试逐帧配对 shutdown 响应
- build: 确定性打包（--sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner + gzip -9n，chmod 归一）
- build: 静态 manifest.json 作 go:embed 源，info.json 只作包内元数据，避免 size_bytes 回填的自指震荡
