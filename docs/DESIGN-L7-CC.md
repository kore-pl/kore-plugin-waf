> 状态: proposal（doc-first，待 lead / architect 审阅） · 归属: waf-l7-design · 更新: 2026-11-30 · 里程碑: 待排
> 关联: task-463（本方案）/ ADR-0052（nginx conf.d 受控写）/ ADR-0060（sshd drop-in + 新类目先例）/ ADR-0028（受控写本体 + §7#1 复审条件）/ ADR-0022（root 命令形状）/ ADR-0023 §3.5（零侵入豁免）/ 裁决37（不内置 web server）
> 写域: 本仓 `docs/DESIGN-L7-CC.md`（新建）；不碰代码、不改 `info.json`、不 bump、不 build/dist、不联网业务、不碰 8787 / `.kore-local-*` / 宿主
> 性质: 新增能力（L7 防护落到站点 nginx）的**纯方案**。审阅通过后才另开实施卡；本文不构成任何已实现承诺，**当前不承诺上线时间**（见 §6.3）。

# DESIGN：WAF 的 L7 防护（CC / 恶意 UA / 目录扫描 / 防盗链）落在站点 nginx

## 0. 结论先行

**推荐方案 A**：在 `pkg/pluginapi` 新增受控写类目 `nginx.waf.conf.d` + 内容策略 `nginx.waf.v1`（与 ADR-0060 给 sshd 加 `sshd.config.d` + `sshd.dropin.v1` 同构），waf 插件声明 `file_write` + 两个**已存在形状**的 root action（`nginx -t` / `nginx -s reload`），写一个 http 上下文的自包含片段 `kore-waf-cc.conf`；**P0 只做全站 CC 限速**，正文由纯文本 allowlist 判定、写后 `nginx -t`（语法/锁死门）+ `nginx -T` dump 复核（生效性门）双门把守，失败即回滚。

三条硬结论（每条的实证见 §1/§3）：

1. **不能靠"放开 site 的 allowlist"实现 L7。** 当前策略把 L7 需要的指令**无条件拒绝**：`limit_req_zone`（`kore/pkg/pluginapi/nginxconf.go:122`）、`limit_conn_zone`（`:123`）、`map`（`:119`）、`geo`（`:121`），且拒绝理由写的是「site 不需要」；而 ADR-0052 §7 复审条件 #2 明令「禁止直接放开 allowlist，先评估结构化表达」。**因此唯一合规路径是新类目 + 新策略 + 新 ADR**，不是改 site 的清单。
2. **插件不 exec nginx 也不构成阻塞。** `nginx` 的 5 条形状（`-t` / `-T` / `-s reload` / `-v` / `-V`）已在 `pkg/pluginapi/rootpolicy.go:136-143`，waf 只要按形状声明 root action 即可，**ADR-0022 无需任何修改**。
3. **CC 可以只写 http 上下文，不需要动 site 的 server 块。** `limit_req_zone` 是 http 级指令，`limit_req` / `limit_conn` 官方上下文为 `http, server, location`；conf.d 在标准布局里被 include 在 `http{}` 内（ADR-0052 §1.2 已核实）。于是"区域定义 + 引用"可以放进同一个文件、对所有 vhost 全局生效——**P0 零 site 改动、零跨仓契约**。这一条是**推断**（nginx 官方文档记忆，本机不许跑 nginx），必须先过 §4 的 P0-0 隔离 VM 认证；若认证失败，方案 A 退化为"必须改 site include"的 P1-only 形态，工作量翻倍（§3.5 已列）。

**UA / 目录扫描 / 防盗链（P1）不是同一档难度**：`if` 只在 `server` / `location` 上下文合法，而 waf 写的文件只能落在 http 上下文的 `include` 点，**无法注入到 site 生成的 server 块内部**（`kore-plugin-site/render.go:9-41` 整块生成且带 marker）。所以 P1 必须先拍板一个**跨仓契约**（§4.2 给三个候选），不能假装 MVP 能带。

---

## 1. 现状实证（①）

> 证据等级：本节全部为**【实证】**（读本仓与 `kore` 源码，带 `file:line`）。卡面说的「12 个 root_actions」已过时，实际是 14 个（§1.3）。

### 1.1 waf 当前真实能力

| 层 | 能力 | 证据 |
| --- | --- | --- |
| 引擎层（只读） | 探测宿主已装 modsecurity / naxsi / coraza / crowdsec，数规则、tail 日志 | `internal/wafop/rules.go:22-60`（`ListRules` 只统计不部署）、`rules.go:90-107`（缺省规则目录）、`rules.go:351-357`（`installHint` 仅给安装建议） |
| 数据面（nft） | 封禁集合 4/6、SYN 限速、单 IP 并发上限；`observe`/`enforce` 双模式 | `internal/wafop/ruleadmin.go:49-73`（4 条内置规则）、`types.go:26-30`（模式枚举）、`info.json` 的 12 条 `nft-*` root action |
| 规则编辑 | 自定义规则的匹配器**只有 L3/L4** 六类，动作只有 `drop`/`accept` | `ruleadmin.go:120-158`（`CompileRuleExpr` 白名单：`ip saddr` / `ip6 saddr` / `tcp dport` / `udp dport` / `ct state` / `tcp flags syn`）、`:242-248`（`checkAction`） |
| 配置面 | 显式结构体（G-24 合规），5 个字段 | `config.go:40-60`（`fileValues`）、`internal/wafop/types.go:63-74`（`Settings`） |
| 宿主写入面 | **只有 nft**，零文件写、零 exec nginx | `info.json` 14 条 root action 的 argv 全为 `nft ...`；`internal/wafop/types.go:203-213`（`RootActionFunc` 通道签名） |

### 1.2 缺口清单（L7 相关的每一处硬阻断）

| # | 缺口 | 证据 | 影响 |
| --- | --- | --- | --- |
| G1 | `limit_req_zone` / `limit_conn_zone` / `map` / `geo` 被**无条件拒绝** | `kore/pkg/pluginapi/nginxconf.go:119-123`（`DeniedNginxDirectives`），拒绝理由：「属共享内存/全局状态，site 不需要」 | 现有 `nginx.vhost.v1` 策略**结构上无法**表达 CC 限流 |
| G2 | 叶子指令走 allowlist，未列出即拒 | `nginxconf.go:475-494`（`validateLeaf`，「不在 allowlist 内」）、`:514-538`（约 23 条，无一条 L7 限流/UA 判定） | 即使上一条放开，也要逐条扩 allowlist |
| G3 | 块指令只有 `server` / `location` / `if` 三种，且 `if` 只接受 `(!-e $request_filename)` 两个 token | `nginxconf.go:403-458`（`blockContext`）、`:446-449`（`if` 条件精确匹配） | UA/扫描器拦截（`if ($http_user_agent ~ …) { return 403; }`）**今天不可能**通过校验 |
| G4 | 片段**必须含至少一个 server 块** | `nginxconf.go:317-319` | 「只写 http 级限流、不定义站点」这种合法形态会被判非法 |
| G5 | 受控写只有两个类目，且内容策略与类目**一一绑定** | `kore/pkg/pluginapi/filewrite.go:89-113`（`nginx.conf.d` + `sshd.config.d`）、`:48-62`（`FileWrite` 声明，`content_policy` 必须与类目一致）、`filewrite.go:120-124` 附近「声明与类别不一致直接拒绝」 | waf **不能**复用 site 的 `nginx.conf.d`（策略被绑死成 `nginx.vhost.v1`），只能新增类目 |
| G6 | 新增类目是协议级变更 | `filewrite.go:74-76` 注释原文「新增类别 = 扩内核写面：必须先改 ADR-0028 §8 白名单并新增 ADR（ADR-0028 §7#1）」 | 必含一个 ADR + ADR-0028 追加修订 |
| G7 | 内核不重复维护路径真源 | `kore/internal/core/filewrite/filewrite.go:43-66`（`AllowedPrefixes` 从协议类目派生）、`declared.go:44-117`（`WriteDeclared` 全链：插件名 → 声明 → 文件名 → 类目 → 正文 → 属主 → 原语） | 新类目**零新路径校验代码**（与 ADR-0060 §3.1 同口径） |
| G8 | 横向覆盖已被挡住 | `declared.go:62-69`（强制 `kore-<plugin>-` 前缀，waf → `kore-waf-*.conf`） | 天然与 site 的 `kore-site-*.conf` 分属两个命名空间 |
| G9 | 插件自身的「L7 无法实现」是**已公开的产品口径** | `kore/web/waf.js:1138-1140` 原文：「按 URL 路径 / User-Agent 拦截属于 HTTP 层规则，需要宿主装 ModSecurity / Naxsi 并启用其规则文件——kore 只写自己 `kore_waf` 表里的网络层规则，不改宿主的 nginx / Apache 配置」 | 本方案一旦落地，这句文案必须同步改（G-06），否则文档与实现不一致 |

### 1.3 与卡面描述的偏差（核实结论）

| 卡面说法 | 实证 | 处置 |
| --- | --- | --- |
| 「`info.json` 的 **12 个** root_actions」 | 实际 **14 个**（`nft-init-table` / `-set4` / `-set6` / `-chain` / `nft-mode-observe` / `nft-mode-enforce` / `nft-flush` / `nft-ban4` / `nft-ban6` / `nft-unban4` / `nft-unban6` / `nft-list` / `nft-add-rule` / `nft-delete-rule`） | 以本文为准；另注：ADR-0023 §1 表也写「waf 12 条」，属同源的过时漂移，实施卡内一并订正 |
| 「走 **site 插件已有**的受控写通道」 | 通道是**内核**的，不是 site 的：每个插件自己声明 `file_write`（`site/info.json` 的 `vhost-write` 只是 site 的声明）。waf 无法"借用"，必须自己声明，且因 G5 必须新类目 | 卡面语义修正为「复用 site **在同一条内核通道上**的既有先例（ADR-0052）+ 复用 sshd 的**新类目先例**（ADR-0060）」 |
| 「`nginx -t` / reload 走内核 root-action」 | 形状已存在（`rootpolicy.go:136-143`），waf 只需声明 | 结论一致，但**不需要**动 ADR-0022 |
| 「不能给插件用户 conf.d 目录写权限」 | 与 ADR-0052 §4.2 否决项 B 一致（`docs/DECISIONS/0052-nginx-vhost-controlled-write.md:142`） | 本方案不涉目录授权 |

---

## 2. 竞品做法对照（②）

> 证据等级：本节**没有**可引用的宝塔 / 1Panel WAF 一手原文，全部标【推断】。仓库里能查到的只有"有此功能"级别的矩阵断言，不能作为设计判据。

### 2.1 仓库内可用的材料（一手 / 二手分级）

| 材料 | 等级 | 能支持什么 |
| --- | --- | --- |
| `kore/docs/FEATURE-PARITY.md:41` WAF 行 | 【二手·矩阵断言】原文只有「有（专业版核心卖点）\| 有 \| `waf`（规则集 + 拦截日志）\| 基础级 \| M4」 | 只能证明「竞品有 WAF 且是专业版卖点」，**不能**证明 CC / UA / 目录扫描 / 防盗链四件事的判据与可配置项 |
| `FEATURE-PARITY.md:123` 验收判据 | 【二手】「提交注入 payload → 403 + 拦截日志」 | 判据只覆盖注入，不含 CC |
| `FEATURE-PARITY.md:144` | 【决策】「规则订阅/WAF 云规则：不做，联网更新通道 → 本地规则集 + 可 diff 的规则文件」 | P1 若走规则文本路线必须本地化、可 diff；这是 G-11 边界 |
| `FEATURE-GAP-BACKLOG.md:70` | 【硬证据·本仓自评】标题原文「C4 — WAF 规则编辑器已落地；CC/UA/HTTP 层规则真缺」 | 缺口是仓库自己承认的 |
| `FEATURE-GAP-BACKLOG.md:293-294` | 【硬证据·门槛判定】「**ADR / 用户裁决前置（不派实现卡）**：C4-CC/UA/HTTP 层规则（需新 ADR 覆盖宿主 ModSecurity/Naxsi 集成，越过 ADR-0023 零侵入）」 | 直接对应本方案的方案 C：**已有既定门槛结论**，不是新发明 |
| `.agents/verify/waf-ruleadd-live.md` | 【一手·真机】0.5.3 在私有 netns + nftables 1.1.6 下 `rule.add → 回读 handle → rule.remove` 全 PASS | nft 数据面已有一手机制证据，可作为"L4 已闭合"的依据 |

**结论**：① 竞品"有"无法量化成设计需求；② 我们唯一可以合法引用的"功能级"结论，是**仓库自己判定缺口存在且需要 ADR**（C4）；③ 因此本文的设计基线不是"对齐宝塔"，而是"在 G-31 / 裁决37 / ADR-0022 约束下，能真落地的 L7 最小闭环"。

### 2.2 宝塔 / 1Panel WAF 的 CC 口径（**全部推断**）

| 项 | 【推断】竞品做法 | 依据强度 |
| --- | --- | --- |
| CC 防护 | 按 URL / 按 IP 的请求频率阈值 + 超限拦截（常见形态：N 次 / M 秒，可配），拦截返回 503 或自定义页 | 推断：面板类 WAF 的通用形态；无一手原文 |
| 恶意 UA | 关键词/正则黑名单匹配 User-Agent，命中直接 403 | 推断：同上 |
| 目录扫描 | 对敏感路径（`.git` / `.env` / `phpmyadmin` 等）返回 404/403，或统计 404 频次判定扫描 | 推断 |
| 防盗链 | `Referer` 白名单 / 空 Referer 策略，命中 403 | 推断 |
| 实现载体 | 由面板**内置的 nginx（OpenResty）**执行，配置由面板生成到自己的 vhost | 推断；但与本项目结构**不可比**（kore 不内置 web server，裁决37） |

**不做的事**：不因为"竞品有"就认为必须有（§6.2）；也不把推断当判据写进验收（§4 的判据全部基于我们自己的可执行命令）。

---

## 3. 候选方案（③）

### 3.1 方案总览（7 项逐条对齐卡面要求）

| 维度 | **A. 新受控写类目 + http 级自包含片段（推荐）** | B. 全部塞进 site 插件 | C. 复用宿主 ModSecurity/Naxsi 规则集 | D. 不做 L7，只把 nft L4 做深 |
| --- | --- | --- | --- | --- |
| 做法 | 新类目 `nginx.waf.conf.d`（Dir 仍是 `/etc/nginx/conf.d/`）+ 新策略 `nginx.waf.v1`；waf 写 `kore-waf-cc.conf`（http 级 `limit_req_zone`+`limit_req`+`limit_conn`） | site 的 vhost 渲染时顺带写 L7 指令 | waf 只下发 modsec/coraza 规则文件，不装引擎 | 只扩 nft 规则（URL 不可见，等于不做 L7） |
| 用户价值 | **高**：CC 防护真实生效、全站默认；不依赖宿主装引擎 | 中：功能在"站点"页，不在"WAF"页，与用户心智错位 | 低：仅对已装引擎的宿主有效（本机与多数用户没有） | 低：L7 缺口原样保留 |
| 工作量 | 内核 2 + waf 3 + 前端 1.5 + 隔离 VM 0.5 ≈ **7 人日** | 5 人日，但职责错位 | 8–10 人日（含引擎集成与规则语义评估） | 1 人日 |
| 风险 | 中：新内容策略是安全关键代码（fuzz + 红队绕过集）；生效性依赖 nginx 布局 | 中高：site 策略 `nginx.vhost.v1` 同样拒绝 L7 指令（G1/G2）→ **仍需新类目**，只是把新类目塞进 site 仓，跨仓度更高 | **高**：规则文本可含引擎级危险构造（`SecRuleEngine Off`、执行类动作等），`nginx -t` 完全看不见；且规则目录不在白名单 | 低 |
| 破 G-31？ | **不破**：写入走受控通道 + `changes.jsonl`，属 ADR-0023 §3.5 豁免 #3（「用户批准的宿主变更：nginx conf.d…」）；不新增路径/用户/unit | 同 A | **可能破**：规则目录（如 `/etc/modsecurity/`、`/usr/share/modsecurity-crs/`）不在 ADR-0028 §3 白名单，须先改 §7#1 白名单 | 不破 |
| 需新 ADR？ | **是**（1 个），并按 ADR-0028 §9 先例追加 §10 修订记录 | 是（且要改的是 site 的内容策略，等于同时改协议类目） | 是，且**规模最大**（改 ADR-0028 白名单 + ADR-0023 判定 + 引擎集成裁决） | 否 |
| 需隔离 VM 验证？ | **是**（P0-0：http 级 `limit_req` 合法性与生效性；这是承重推断） | 是（同 A） | 是，且需更重（引擎版本矩阵 + 规则语义） | 否 |
| 对 `nginx -t` 失败回滚的影响 | **可控**：写后 `-t` 失败即按受控写备份还原；`-t` 只当语法门（ADR-0052 §3.3 已证明它**不是**安全门） | 同 A，但回滚要穿过 site 自己的 vhost 备份/清单 | **最差**：引擎规则语法错误会在 reload/重启时拖垮整个 nginx；`-t` 看不见规则语义 | 无影响 |

### 3.2 方案 A 的落地形态（关键设计）

**A-1 类目（协议数据，零新路径代码）**

```
PrefixClass:      "nginx.waf.conf.d"
Dir:              "/etc/nginx/conf.d/"      // 与 site 同一个目录，已在白名单内 → 不新增白名单目录
Suffix:           ".conf"
Mode:             FileWriteModeRoot0644     // 唯一允许值
Owner:            "root:root"
PluginNamePrefix: true                      // 强制 kore-waf-*.conf
ContentPolicy:    "nginx.waf.v1"
MaxBytes:         32 KiB（远小于协议硬顶，CC 片段实测只需 ~400 字节）
```

与 `nginx.conf.d` 的唯一差别是 `ContentPolicy` 与 `PrefixClass` 名。**因为它俩必须绑定**（`filewrite.go:48-62` + `:120-124`），所以"waf 复用 site 类目"在协议层直接被拒——这正是新类目不可省的原因。

**A-2 内容策略 `nginx.waf.v1`（默认全拒，只放 P0 需要的 4 条叶子 + 1 条限值）**

| 规则 | 内容 |
| --- | --- |
| 结构 | **不允许任何块**（无 `server`/`location`/`if`）；顶层只允许叶子指令，总数 ≤8 |
| 必需 | 至少 1 条 `limit_req`（否则片段无意义） |
| `limit_req_zone` | 恰好 **3** 个参数（`<key>` / `zone=` / `rate=`；缺 `rate` 报 `invalid number of arguments`，故不是"2–3 个"）：`<key> zone=<名>:<size> rate=<n>r/s\|<n>r/m`；`<key>` 只允许 `$binary_remote_addr`；`<名>` 必须 `kore_waf_` 前缀；`<size>` ≤ `16m`；`rate` 1..1000 |
| `limit_conn_zone` | `<key> zone=<名>:<size>`，同上约束 |
| `limit_req` | `zone=<名>` + 可选 `burst=<1..1000>` + 可选 `nodelay`；`<名>` 必须已在本片段定义（同一文件的先定义后引用，自包含）。**注**：nginx 实测**不要求**这个顺序（同文件后定义、跨文件后定义都 `nginx -t` 通过，`ngx_shared_memory_add` 是先占位后填充），"自包含/先定义后引用"是我们**自己加的安全选择**（回滚=删一个文件），不是 nginx 语义限制——见附录 C |
| `limit_conn` | `<zone名> <1..10000>`（**没有 `zone=` 前缀**——`zone=` 只属于 `limit_req_zone` / `limit_conn_zone` 定义侧，写成 `limit_conn zone=…` 会 `nginx -t` 失败，见下方订正说明） |
| `limit_req_status` / `limit_conn_status` | 只允许 429 / 503（默认 503）。**注**：nginx 本身接受 400–599（`limit_req_status 200` 报 `value must be between 400 and 599`），429/503 是本策略的收窄，不是 nginx 限制 |
| 显式拒绝（带理由） | `map` / `geo` / `if` / `server` / `location` / `upstream` / `proxy_*` / `root` / `alias` / `access_log` / `error_log` / `ssl_*` / `include` / `load_module` / Lua / njs / WebDAV 族（沿用 `DeniedNginxDirectives` 全集 + `deniedNginxPatterns` 的 4 个前缀族） |
| 通用前置 | 复用 `ValidateFileWriteContent` 的公共前置：大小 / UTF-8 / NUL / 控制字（`filewrite.go` 的现有入口，一行不改） |

**A-2 订正说明（2026-11-30，一次性 `nginx:alpine` 容器逐条 `nginx -t` 实测）**

- **`limit_conn` 曾误写 `zone=` 前缀**：`limit_conn zone=kore_waf_conn 50;` 会被 nginx 当作 zone 名 `zone=kore_waf_conn` 去查共享内存区，报 `[emerg] zero size shared memory zone "zone=kore_waf_conn"`、`nginx -t` **exit 1**（连"syntax is ok"都是先打后炸）。正确形态是 `limit_conn kore_waf_conn 50;`。此笔误最初在 A-2 表与附录 B 各有一处，均已订正；照抄会让 P0 直接挂。
- **`limit_req_zone` 不是"2–3 个 token"而是恰好 3 个**：省掉 `rate=` 报 `[emerg] invalid number of arguments in "limit_req_zone" directive`、exit 1。已订正为「恰好 3 个参数」。
- **表格里刻意收窄的项（不是 nginx 限制，是实现时要自己判的）**：`<key>` 只许 `$binary_remote_addr`（nginx 也接受 `$request_uri`/`$server_name`）、`<名>` 必须 `kore_waf_` 前缀（`zone=cc` 合法）、`<size>` ≤16m（20m 合法）、`rate` 上限 1000（1001 合法）、状态码只 429/503（nginx 允许 400–599）、`limit_req` 参数必须规范顺序（nginx 允许 `nodelay burst=20` 倒序）。这些是**策略面**，不是语法面——实现时写进 `nginxwaf.go` 的校验，别误以为 nginx 会替你拦。
- **"先定义后引用"同属策略面**：同文件后定义、跨文件后定义都实测 exit 0。我们的自包含约束是为了「回滚=删一个文件、不依赖 site 渲染顺序」，实现里必须**主动**校验"引用名已在本片段出现"，nginx 不会报错。

安全论证要点（写进新 ADR）：本策略**不引入**任何"能在 root 进程内产生副作用"的指令——`limit_req_zone` 只是共享内存区声明（有界 ≤16m），`limit_req`/`limit_conn` 只是对已有请求计数的判定，`limit_req_status` 只改返回码。与 `access_log` / `perl_*` / `lua_*` 那类"以 root 打开任意文件 / 执行代码"的指令是完全不同的危害类。

**A-3 写后三道门（"先不静默失败"的机制）**

1. **内容门（写盘前，纯文本）**：`nginx.waf.v1` allowlist。不含任何"先执行再判断"的动作。
2. **语法/锁死门**：`nginx -t`（root action，形状 `-t`）。失败 → 按受控写备份还原 → 再 `-t` 确认还原后仍合法 → **不 reload**、报 `E_UPSTREAM` + 原文。注意 ADR-0052 §3.3 的硬否证：`-t` 是语法门，**不是**安全门，安全由第 1 道门承担。
3. **生效性门**：`nginx -T`（形状 `-T`，打印完整配置）→ 在 dump 中查找 `kore-waf-<片段名>` 的 header 与我们的唯一 marker 注释。**找不到 = 写了但没生效**（容器内 nginx 未挂载宿主 conf.d / 非标准 include 布局 / 片段被后续 include 覆盖）→ 回滚 + `E_UNSUPPORTED` + 中文提示（"本机 nginx 未把 `/etc/nginx/conf.d` 纳入 http 上下文，L7 限流无法生效；请确认站点插件的 nginx 模式"）。
4. reload 只在 1+2+3 全绿后执行一次；reload 失败不静默（沿用 `needroot.go` 的错误透传风格）。

**A-4 与现有 nft 数据面的职责边界（卡面硬约束 5）**

| 场景 | 谁执行 | 依据 |
| --- | --- | --- |
| L3/L4 封禁（手动 ban IP、SYN 扫描、单 IP 并发上限） | **nft**（现状不变） | `ruleadmin.go:49-73` |
| L7 频率限制（CC） | **nginx**（本方案） | `limit_req` 语义在 http 层 |
| 冲突裁决 | **nft 优先**：同一 IP 被 nft drop 后，请求到不了 nginx，nginx 侧的计数与拦截自然不参与 | 执行位置天然有序（L3 先于 L7） |
| 重复 | **允许并存**且语义不重叠：nft 管"连接数/新建速率"，nginx 管"HTTP 请求速率"；**不把 nft 的计数结果喂给 nginx**（两者计数器不同源，交叉会制造不可解释的差异） | 设计选择 |
| 关闭顺序 | 关 L7 只删片段 + reload；关 nft 只 flush 表。两者互不依赖 | — |

**A-5 配置面（G-24 显式结构，不给 map）**

```go
// internal/wafop 新增（示意，非本次实现）
type L7Settings struct {
    Enabled   bool   `json:"enabled"`
    RatePerSec int   `json:"rate_per_sec"` // 1..1000，默认 10
    Burst      int   `json:"burst"`        // 1..1000，默认 20
    NoDelay    bool   `json:"nodelay"`     // 默认 true
    ConnLimit  int   `json:"conn_limit"`   // 1..10000，默认 50
    StatusCode int   `json:"status_code"`  // 429|503，默认 503
}
```

---

### 3.3 方案 B（全部塞进 site）为什么不是"更省事"

- site 的 vhost 写入走的是同一套 `file_write`，但它绑定的是 `nginx.vhost.v1`（`site/info.json` 的 `vhost-write.content_policy`），而这个策略**同样拒绝** `limit_req_zone`（G1）。要在 site 里做 L7，仍然要**新类目 + 新策略**，只是把新类目放进 site 仓。
- 更麻烦的是 vhost 片段必须"含 server 块且只含 `vhost-write` 类目允许的指令"（`nginxconf.go:317-319`）；把 CC 指令塞进同一个片段会让 verifier 无法区分"站点配置"与"防护配置"，也让回滚粒度从"一个文件"退化为"重渲染整块 vhost"。
- 用户心智：用户在 WAF 页期待看到防护开关，不在站点页。
- 唯一真实优点是"零跨仓"——但方案 A 的 P0 本身也不跨仓（waf 自己声明自己的 `file_write`），所以这个优点不成立。

### 3.4 方案 C（复用宿主 ModSecurity/Naxsi）为什么被否

1. **门槛已定**：`FEATURE-GAP-BACKLOG.md:293-294` 原文要求「需新 ADR 覆盖宿主 ModSecurity/Naxsi 集成，越过 ADR-0023 零侵入」——这是仓库既定结论，本文不重复论证只引用。
2. **白名单缺口**：规则目录（`/etc/modsecurity/`、`/usr/share/modsecurity-crs/rules` 等，见 `rules.go:90-107`）不在 ADR-0028 §3 白名单，须先改 §7#1（`0028-controlled-file-write.md:114` 原文「需要写白名单外的路径 → 先改本 ADR 的白名单」）。
3. **`nginx -t` 完全看不见规则语义**：规则文本错误会让宿主 nginx 起不来（若引擎挂在 nginx 上），而语法门对它无效——回滚影响面是"整站不可用"，不是"限流不生效"。
4. **价值前置条件苛刻**：宿主必须已经装了引擎；`rules.go:351-357` 的 hint 说明这在本项目里是"建议用户自己装"，不是默认状态。
5. **与 G-11 语义冲突风险**：一旦开始维护引擎规则集，很容易滑向"云端规则订阅"（`FEATURE-PARITY.md:144` 明确不做）。

### 3.5 被否决/未采用的变体（含 P1 的坑）

| 变体 | 为什么不用 |
| --- | --- |
| **影子 server 块**：waf 写一个 `server { listen 80; server_name <域名>; if (...) { return 403; } }` | nginx 对同 `server_name`+同 `listen` 的多块只认**先出现**的一个并给 "conflicting server name" 警告；`conf.d/*.conf` 按字典序 include，`kore-site-*` 早于 `kore-waf-*` → waf 的块会被忽略，且告警不阻断、属于**静默失效**（正是我们要避免的） |
| **日志分析 + nft 封禁**（L7 识别、L3 执行） | 需要持续读日志 → 常驻 or 定时器 → 撞 G-19（禁止新 ticker）与 `lifecycle=lazy`（用完即退）；退化成"用户点一下分析最近 N 分钟"，就不是 CC 防护。可作为 D 的变体，不作为主案 |
| **放开 site 的 allowlist** | ADR-0052 §7#2 明令禁止；且会把 L7 的共享内存指令面暴露给"只是建站点"的路径 |
| **给插件用户 conf.d 目录写权限** | ADR-0052 §4.2 已实测否决（目录写权限 = 改名/覆盖他人 vhost，`nginx -t` 不拦） |
| **把 `nginx -t` 当安全校验** | ADR-0052 §3.3 硬否证（`access_log /etc/shadow` 也 exit 0）；本文只用它当语法门 |

---

## 4. 推荐分期（④）

> 分期原则：**MVP 先解决"CC 真的生效且失败可见"**，把"要跨仓契约才能做对"的部分推到 P1。每期判据都是可执行命令 + 期望输出，不写"看起来正常"。

### 4.0 P0-0 前置认证（**承重推断的唯一出路**，0.5 人日）

在**隔离 VM**（非本机、非 8787、非 `.kore-local-*`）上认证三件事：

| # | 命令（隔离 VM） | 期望输出 | 认证什么 |
| --- | --- | --- | --- |
| V1 | 写一个 `http { … }` 配置，把 4 行片段 include 进 http 上下文，`nginx -t -c <该配置>` | `configuration file ... test is successful`，`echo $?` = `0` | `limit_req_zone` / `limit_req` / `limit_conn_zone` / `limit_conn` 在 **http 上下文**合法 |
| V2 | `nginx -c <该配置> -g 'daemon off;'` 后连打 30 次 `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/` | 前 N 次 `200`，其后出现 `503`（或按 `limit_req_status` 配的 429） | 限流**真的生效**，且 `limit_req` 在 http 级对 server 生效 |
| V3 | `nginx -T -c <该配置> \| grep -c 'kore-waf'` | `≥1` | `-T` dump 能作为"生效性门"的判据（A-3 第 3 道门） |

**若 V1/V2 任一失败**：方案 A 的 P0 形态作废，改为"必须由 site 的 server 块 include"（即下 §4.2 的 P1 契约提前到 P0），工作量 ×2，且跨仓顺序变紧。**这个认证必须在写实施卡之前做**，不允许"先实现再看"。

### 4.1 P0 · MVP（CC 防护，零 site 改动，零跨仓）

**交付物**

| 仓 | 改动 | 说明 |
| --- | --- | --- |
| `kore` | `pkg/pluginapi/filewrite.go` 增类目常量与 `FileWritePrefixClasses["nginx.waf.conf.d"]`；新增 `pkg/pluginapi/nginxwaf.go`（策略 `nginx.waf.v1`）；`ValidateFileWriteContent` 增一个 case；`ValidateFileWriteContent`/`ValidateFileWrite` 的单测 + fuzz | 零新路径校验代码（G7） |
| `kore` | 新 ADR（编号待定）+ `docs/DECISIONS/0028-controlled-file-write.md` 追加 §10 修订记录（append-only，照 §8/§9 先例） | G6 |
| `kore-plugin-waf` | `info.json` 增 3 条 root action：`waf-conf-write`（`file_write`，`prefix_class=nginx.waf.conf.d`，`writes_host=true`，`target` 逐字等于 `/etc/nginx/conf.d/`）、`nginx-test`、`nginx-reload`；新增 wafop 的 `L7Apply`/`L7Status` 方法；`requires_kore` 下界 `0.1.0` → `0.1.1`（G-14，site 已是 `>=0.1.1`） | 版本 0.6.0 → 0.7.0 |
| `kore` | `web/waf.js` 增「CC 防护」表单（开关 / 速率 / burst / 并发 / 状态码）+ 空状态 + 错误提示；**同步改 `:1138-1140` 那段"不做 HTTP 层"的文案** | G-28 + G-33 + G-06 |

**验收判据（隔离 VM 上真跑）**

| # | 命令 | 期望输出 |
| --- | --- | --- |
| P0-1 | `go test ./pkg/pluginapi/ -run 'NginxWAF' -count=1`（kore 仓） | `ok`，且含 4 个负例（`map` / `if` / `server` 块 / `zone` 无 `kore_waf_` 前缀）逐条被拒 |
| P0-2 | `curl -s -X POST .../api/v1/plugins/waf/invoke -d '{"method":"l7.apply","params":{"enabled":true}}'`（隔离实例） | `200`；`ls -l /etc/nginx/conf.d/kore-waf-*.conf` → `-rw-r--r-- 1 root root`；`head -3` 含 `# kore-waf` marker |
| P0-3 | `nginx -t` | `test is successful`，`echo $?` = `0` |
| P0-4 | `for i in $(seq 1 40); do curl -s -o /dev/null -w '%{http_code}\n' http://<site>/; done \| sort \| uniq -c` | 出现 `503`（或配置的 429）计数 > 0，且 200 计数 > 0 |
| P0-5 | 同一次 apply 后 `nginx -T \| grep -c 'kore-waf-cc'` | `≥1`（生效性门） |
| P0-6 | `l7.apply` 传非法参数（`rate=0` / `burst=99999` / `status=200`） | `400` + `code=E_INVALID` + 中文文案 ≥8 字且含「请/应/需/例/如」（G-33 A3） |
| P0-7 | 关闭（`l7.apply {"enabled":false}`）后 `ls /etc/nginx/conf.d/kore-waf-*.conf` | 文件已删；`nginx -t` exit 0；再打 40 次全部 200 |
| P0-8 | 人为把片段改成非法（模拟写坏）→ apply | `nginx -t` 失败 → 文件被还原 → **nginx 仍在服务**（旧配置继续生效）→ 响应里带 `-t` 原始错误 |
| P0-9 | `git status --short`（三仓） | 只有预期文件；`bash kore/scripts/docs-check.sh` exit 0 |

**MVP 的已知边界（必须写进 UI 与文档）**：只覆盖"全站统一 CC"，**不支持按 URL / 按站点独立阈值**（那需要 server 级注入 → P1）；ACME 挑战路径没有豁免（速率设置保守即可，见风险 R3）。

### 4.2 P1 · 完整（UA / 目录扫描 / 防盗链）

**前置：必须先拍板一个跨仓契约**（这是本方案里唯一未定、且不能由实现者自选的地方）。

| 契约 | 做法 | 代价 | 评价 |
| --- | --- | --- | --- |
| C1 新子目录 + site 固定 include | 新类目 `Dir=/etc/nginx/conf.d/kore-waf.d/`；site 的 `renderVHost` 在每个 server 块内加一行 `include /etc/nginx/conf.d/kore-waf.d/*.conf;` | waf 写 per-域名文件 → 但 glob 会把**所有域名**的片段 include 进**每个** server → 语义错（A 域的规则管到 B 域）。除非 site 按域名 include 具体文件，则又要求文件恒定存在 | **否决**（glob 语义错；精确 include 有存在性耦合） |
| C2 site 占位 + waf 覆盖同一文件 | site 建站时写空占位 `kore-waf-<domain>.conf`，waf 覆盖它 | 两个插件写同一文件：违反"一个文件一个 owner"，且 site 的类目要求 `kore-site-` 前缀 → **协议层直接冲突** | **否决** |
| C3 http 级单文件 + 每域名 zone 键 | 不注入 server 块：`limit_req_zone $binary_remote_addr$server_name zone=…` 之类，把"按域名"做进 zone 键 | 只能表达"频率"，**表达不了 UA / Referer / URI 匹配**（这三类必须 `if`/`location`） | 只能解决 CC 的精细化，不解决 P1 的功能 |
| C4 site 改 `if` 形状 + 注入固定 UA 规则 | 由 site 在 vhost 内写死一段固定的 UA/扫描器拦截（规则来自 waf 的**配置**，但由 site 渲染） | 两个插件共享一个配置面；规则变更要 site 重新渲染 vhost；责任边界模糊 | 可行但**职责颠倒**，需要 lead 裁决 |

**结论：P1 不是"再写个策略"就能完成的功能，而是一个跨仓契约决策**。建议在 P1 开局先由 lead 裁决 C1–C4（或提出 C5），再开实施卡。**本文不预先选择**，也不承诺 P1 时间。

### 4.3 P2 · 深化（可选，全部需单独立卡）

- `limit_req_dry_run on` 的 observe 模式（需 nginx ≥1.17.1，版本不支持时 `-t` 会失败并回滚 → 失败可见）。
- 按 URI 的独立限流（zone 键加 `$uri`，**必须披露基数风险**：随机 URI 扫描会撑大共享内存，建议只对白名单 URI 启用）。
- 命中分析接入现有 logs 解析（复用 `rules.go` 的 tail 机制），前端出图需过 G-32 十二条判据。

---

## 5. 涟漪分析（⑤）

### 5.1 `kore-plugin-waf`（bump / dist / 索引重签）

| 项 | 结论 | 依据 |
| --- | --- | --- |
| `info.json` | 必须改：+3 条 root action、`requires_kore` 下界 `0.1.0`→`0.1.1`、`version` → 0.7.0 | G-14（声明 `file_write` 需 kore ≥0.1.1，site 即此值）；`info.json` 是 dist sha 的输入 |
| 版本语义 | **minor**（feat，新增能力） | 项目提交规范 |
| `make dist` | 必须重打 `waf-0.7.0.tar.gz` + `.sha256`；`dist/` 里现有 0.1.0–0.6.0 全部保留（历史 sha 不可改） | G-17「同 `id@version` 只允许一个 sha」 |
| 索引 | `kore-plugins/index/plugins.json` 的 waf 版本+dist sha、`versions.lock.json`、以及引用 waf 版本区间的 `presets/*.json` 需同步 | G-18 预设一致性门禁 |
| 重签 | 索引改完必须 `scripts/sign-index.sh` 重签（`make market-check` 逐字节比对 `market/plugins.js`） | 第 16 段 market 子检查 |
| README | 全文所有 `dist/waf-0.6.0.tar.gz` 引用要改成 0.7.0，否则 `store-check` 报 `README_VERSION_DRIFT`（WARN，不阻断） | G-17 |
| 文档 | `docs/DETAIL*.md`（7 语言）里"不改宿主 nginx 配置"的表述需同步订正 | G-06；与 `web/waf.js:1138-1140` 同一处口径 |

### 5.2 内核（`kore`）

| 项 | 结论 |
| --- | --- |
| 新受控写类别 | **是**：`nginx.waf.conf.d`（Dir 与 site 相同 → **不新增白名单目录**，只增类目） |
| 需要新 ADR | **是**（1 个）+ ADR-0028 §10 追加修订（照 §8 nginx / §9 sshd 的 append-only 先例） |
| ADR-0023 §3.5 | **不需要改**：豁免 #3 原文已含「nginx conf.d」，本方案写入走受控通道并自动产生 `changes.jsonl` 条目，不新增路径/用户/unit |
| ADR-0022 | **不改**：`-t` / `-T` / `-s reload` 形状已存在（`rootpolicy.go:136-143`） |
| ADR-0052 | **不改**：本方案不动 `nginx.vhost.v1`（其 §7#2 明令禁止放开 allowlist；我们走新策略） |
| pluginapi 版本 | **minor bump**（新类目 + 新策略），照 v0.2.0（file_write）/ v0.4.0（sshd 类目）先例 → v0.5.0；waf 的 `requires_kore` 据此定位 |
| 内核代码量 | 不新增路径校验代码；只在 `ValidateFileWriteContent` 的 switch 加一个 case（与 sshd 完全同构） |
| G-01 | 合规：策略实现放 `pkg/pluginapi`（公开 SDK，与 `nginxconf.go` / `sshdconf.go` 同层），`internal/core` 不加业务逻辑；`internal/core/filewrite` 仍然只认协议类目数据 |
| G-19 | 不新增 ticker：CC 由 nginx 执行，waf 只在用户操作时写一次并退出（`lifecycle=lazy` 不变） |
| G-24 | 必须：新配置面用显式 struct（§3.2 A-5 草案），禁 `map[string]any` |

### 5.3 `kore-plugin-site`

| 期 | 结论 |
| --- | --- |
| **P0** | **不改**。include 结构、vhost 模板、渲染逻辑全部不动；waf 的片段落在同一个 conf.d，由 nginx 的既有 http 级 include 直接生效（这是方案 A 最大的工程优势） |
| P1 | 取决于 §4.2 的契约裁决；若选 C4 则 site 需要改 `renderVHost`（`render.go:9-41`）+ bump + dist + 索引 |
| 命名空间 | 不冲突：waf → `kore-waf-*.conf`，site → `kore-site-*.conf`（`declared.go:62-69` 强制前缀，且 `PluginNamePrefix` 由类目声明） |
| 容器模式 | 若站点 nginx 在容器里且宿主 conf.d 未挂载，P0 的生效性门（A-3 第 3 道门）会**明确失败并回滚**，不会静默；这条与 site 的 `nginxModeDocker` 探测（`kore-plugin-site/nginx.go` 的 docker runner）无关，waf 不依赖它 |

### 5.4 前端 `kore/web/waf.js`（1178 行）

| 项 | 结论 |
| --- | --- |
| 是否要改 | **是**（P0 就要）：新增「CC 防护」区块（开关 + 4 个数值 + 生效状态），并订正 `:1138-1140` 的"不做 HTTP 层"文案 |
| G-28 双端截图 | **是**：PC 1440×900 或 1280×800 full-page + 手机 390×844，存 `.agents/verify/screenshots/`，命名 `<场景>-desktop-*.png` / `-mobile-*.png`；另加产品定位自评三问 |
| G-33 | **是**：A1（写操作零参数真跑）、A3（invalid 文案 ≥8 字含「请/应/需/例/如」）、A5（空状态 + 下一步按钮）、A7（主流程 ≤3 点击：WAF 页 → 开 CC → 保存） |
| G-32 | **视情况**：若加"命中趋势"图，则须过 §13 十二条（懒加载、单图 ≤1000 点、hover 带单位等）；P0 建议**不加图**，只给"已生效 / 未生效 + 原因"文字态 |

### 5.5 门禁与跨仓

| 门禁 | 触发点 |
| --- | --- |
| G-01 薄壳 | 逐行核对：`internal/core` 里不出现 nginx 业务词（除既有类目名） |
| G-11 非目标 | P0/P1 都不做云规则订阅、不做多租户 |
| G-15 跨仓变更集 | P0 涉及 `kore` + `kore-plugin-waf` + `kore-plugins` 三仓 → **必须**在 `.agents/BOARD.md` 登记变更集（含各仓 commit/tag 与合并顺序：kore(pluginapi tag) → waf → 索引重签） |
| G-17 / G-18 | dist 两打 + 索引 sha 一致 + 预设区间可解析 |
| G-29 | 隔离验证必须起独立实例（`--config` + state/run/log 落 `/tmp`），不碰 8787 与 `.kore-local-*` |
| G-31 | 写入属 §3.5 豁免 #3，走受控通道 + `changes.jsonl`；**不新增**路径/用户/unit |
| G-28 | 见 §5.4 |

---

## 6. 诚实边界（⑥）

### 6.1 三类证据分清

| 等级 | 本文中的位置 | 说明 |
| --- | --- | --- |
| **【实证】代码** | §1 全部；§0 三条硬结论；§3.1 的 G-31 / ADR 判定；§5 全部涟漪 | 都是读本仓 + `kore` 源码或 ADR 原文得出，带 `file:line` / 章节号，可复核 |
| **【一手】真机** | 仅 `.agents/verify/waf-ruleadd-live.md`（nft `rule.add/remove`）与 ADR-0052 附录 A 的 docker nginx 实验（`access_log` 写 `/etc/cron.d`、`nginx -t` 对 `/etc/shadow` exit 0） | 支撑"nft 数据面已闭合"与"`-t` 不是安全门"两条 |
| **【推断】** | §2.2 竞品 CC/UA/扫描/防盗链的全部口径；§0 结论 3（`limit_req` 的 http 上下文合法性）；§4.2 的 P1 难度判断 | 其中**结论 3 是承重推断**，因此设 P0-0 前置认证；§2.2 的竞品口径**不进任何验收判据** |

**本文没有做的事**：没有跑 nginx（本机不许碰宿主）、没有联网抓竞品文档、没有起 kore 实例、没有改任何代码或 `info.json`、没有 build/dist。所有"会成立"的判断都可以被 P0-0 与 P0 的判据推翻——这是有意的。

### 6.2 不以"竞品有"破 G-11 / VISION

- 竞品 WAF 是**内置 OpenResty 的单体面板**产物；kore 的锚点是"内核不做业务、web server 不内置"（裁决37）。所以**不采用**"kore 也内置一个 L7 代理"的路线——那会让一个低频功能变成常驻进程，直接撞 VISION §3.3（低频功能零常驻）与 G-03 的常驻预算。
- 明确不做：云端规则订阅（`FEATURE-PARITY.md:144`）、多租户 WAF、按用户维度的规则（G-11）。
- 本方案让 L7 的执行成本落在**用户已有的 nginx worker** 上，waf 插件写完即退（lazy），这才符合"薄壳 + 低频零常驻"。

### 6.3 本设计当前不承诺上线时间

本文件是 **proposal**。它不承诺：

1. 不承诺 P0 会进入任何里程碑（`kore/docs/FEATURE-PARITY.md:41` 把 WAF 定在 M4，但 M4 之后的排期不在本文范围）；
2. 不承诺 P0-0 会通过——若 http 级 `limit_req` 认证失败，方案 A 的 P0 形态需要重做，本文相应章节作废；
3. 不承诺 P1 的形式——§4.2 的跨仓契约需要 lead / architect 裁决，本文只列候选与代价；
4. 不承诺与宝塔专业版"功能对齐"——竞品口径无一手原文（§2.1），只做"能落地的 L7 最小闭环"。

### 6.4 未确认清单（必须由后续卡补齐）

| # | 未确认 | 谁会堵住 |
| --- | --- | --- |
| U1 | `limit_req` / `limit_conn` 在 http 上下文的确切合法性（nginx 版本差异） | P0-0 V1 |
| U2 | `nginx -T` 的 dump 是否包含 conf.d 片段（容器/非标准布局） | P0-0 V3 + P0-5 |
| U3 | 本机 nginx 是否为容器模式、宿主 conf.d 是否挂载 | P0 生效性门会**显式失败**，不需要预先探测 |
| U4 | `limit_req_dry_run` 的最低 nginx 版本 | P2 单独立卡时查官方文档 |
| U5 | 宝塔 / 1Panel 的 CC 阈值默认值与可配置项 | 需一手原文（截图/文档 URL），当前无 → 永久标注推断 |
| U6 | RHEL 系 SELinux 是否拦 nginx master 读取新文件 | 隔离 VM 上按发行版矩阵补 |

### 6.5 风险登记（P0 已知，需在实施卡逐条给缓解）

| # | 风险 | 缓解 |
| --- | --- | --- |
| R1 | 全局 CC 阈值对高流量站点过严 → 误伤 | 默认保守（10 r/s，burst 20）+ 可在 WAF 页一键关；UI 上写明"全站生效" |
| R2 | 共享内存 zone 被撑大（`$uri` 基数） | P0 **不用** `$uri` 键；zone ≤16m 由策略强制；per-URI 推迟到 P2 并披露基数风险 |
| R3 | ACME 挑战路径被限流 | 10 r/s + burst 20 对单 IP 的 ACME 请求足够；文档写明若失败可临时关闭 |
| R4 | 多插件写同一目录导致 `conf.d` 膨胀 | 单文件单站点级别；文件数 = 1（P0 全站一个文件） |
| R5 | reload 后配置与文件不一致（用户手改） | 生效性门每次 apply 前用 `-T` 比对 marker；不一致直接报错不覆盖 |

---

## 附录 A：关键证据索引（`file:line`）

**kore-plugin-waf（本仓）**

- `internal/wafop/rules.go:22-60` `ListRules` 只统计不部署；`:90-107` 引擎缺省规则目录；`:351-357` `installHint`
- `internal/wafop/ruleadmin.go:24-35` `ChainRule`；`:49-73` 4 条内置 L3/L4 规则；`:91-98` `RuleChangeResult`；`:120-158` `CompileRuleExpr` 六类 L3/L4 白名单；`:228-240` token 上限 28；`:242-248` 动作仅 drop/accept
- `internal/wafop/types.go:16-23` 引擎枚举；`:26-30` 模式；`:41-60` 预算常量；`:63-74` `Settings`；`:112-133` `StatusResult`；`:143-153` `RulesResult`；`:203-213` `RootActionFunc`/`RootActionOutput`
- `internal/wafop/sys.go:42-52` `Environment`（可注入依赖，测试友好）
- `config.go:40-60` `fileValues`（G-24 显式形状）；`:12-18` 内嵌 `manifest.json` 而非 `info.json`（dist sha 稳定性）
- `info.json`：14 条 root action 全为 `nft`；`version=0.6.0`、`lifecycle=lazy`、`depth_level=production`、`capabilities=["system:read","system:admin"]`、`requires_kore=">=0.1.0 <0.2.0"`
- `internal/plugincfg`（配置原子读写 0600）、`rootaction_client.go:83` root-action URL、`:19` 60s 超时

**kore（内核/协议）**

- `pkg/pluginapi/nginxconf.go:95` `DeniedNginxDirectives`；`:119` `map`，`:121` `geo`，`:122` `limit_req_zone`，`:123` `limit_conn_zone`；`:304-321` `ValidateNginxVHostFragment`（`:317-319` 必须有 server 块）；`:403-458` `blockContext`（仅 server/location/if）；`:446-449` `if` 条件精确形态；`:475-494` `validateLeaf` allowlist；`:514-538` `nginxLeafRules`
- `pkg/pluginapi/filewrite.go:36` `ContentPolicyNginxVHost`；`:39` `ContentPolicySSHDropin`；`:48-62` `FileWrite`（`prefix_class`/`mode`/`content_policy`/`max_bytes`）；`:74-76` 「新增类别 = 扩内核写面…必须新增 ADR」；`:79-95` `FileWriteClass`；`:89-113` `FileWritePrefixClasses`（`nginx.conf.d` + `sshd.config.d`）
- `pkg/pluginapi/rootpolicy.go:136-143` `nginx` 五条形状（`-s reload`/`-t`/`-T`/`-v`/`-V`）
- `internal/core/filewrite/filewrite.go:43-66` `AllowedPrefixes` 从协议类目派生；`declared.go:44-117` `WriteDeclared` 全链；`declared.go:62-69` `kore-<plugin>-` 前缀强制
- `web/waf.js:1138-1140` 「按 URL 路径 / User-Agent 拦截…不改宿主的 nginx / Apache 配置」；全文件 1178 行
- `docs/FEATURE-PARITY.md:41` WAF 行；`:123` 验收判据；`:144` 不做云规则订阅；`:71` WAF 属基础级
- `docs/FEATURE-GAP-BACKLOG.md:70` C4 标题；`:74` 现状引用 `waf.js:1138-1140`；`:293-294` 「需新 ADR…越过 ADR-0023 零侵入」
- `docs/DECISIONS/0028-controlled-file-write.md:69-80` §3 白名单；`:114` §7#1；`:209-233` §8/§9 追加修订先例
- `docs/DECISIONS/0052-nginx-vhost-controlled-write.md:12-13` §0 硬结论；`:25` nginx 形状已存在；`:111` `-t` 不能当安全校验；`:142` 否决目录授权；`§3.3` 内容校验能做什么；`§4.3` 残余风险；`§7` 复审条件
- `docs/DECISIONS/0060-sshd-dropin-controlled-write.md` §3.1 新类目（零新路径代码）/ §3.2 策略 / §3.3 应用≠reload / §3.4 内容门 vs 语法门
- `docs/DECISIONS/0022-root-command-shapes.md:37-46` 形状表口径（含 §7 去掉 `sed`）

**kore-plugin-site（先例）**

- `info.json` 的 `vhost-write`（`file_write` + `prefix_class=nginx.conf.d` + `content_policy=nginx.vhost.v1` + `writes_host=true`）/ `vhost-delete`
- `rootactions.go:12-39` 五条动作 id + 三处同步契约（切片 / `info.json` / 调用点，单测双向比对）
- `vhost.go:41-47` `protocolVHostDir="/etc/nginx/conf.d"`（目录由协议决定，插件无权指定）；`:20-33` `vhostStore`
- `needroot.go:21-38` 三条极短 hint（权限不足唯一出口，ADR-0052/0053 原文引用）
- `render.go:9-41` `renderVHost`（整块生成 + marker；P1 契约改动的落点）
- `requires_kore=">=0.1.1 <0.2.0"`（G-14 下界先例）

## 附录 B：`nginx.waf.v1` 期望片段形态（P0 目标产物）

```nginx
# kore-waf-cc：由 kore-plugin-waf 生成（受控写 nginx.waf.conf.d / nginx.waf.v1）
# marker: kore-waf-cc v1
limit_req_zone  $binary_remote_addr zone=kore_waf_cc:10m  rate=10r/s;
limit_conn_zone $binary_remote_addr zone=kore_waf_conn:10m;
limit_req  zone=kore_waf_cc burst=20 nodelay;
limit_conn kore_waf_conn 50;
limit_req_status  503;
limit_conn_status 503;
```

> 6 条指令、约 400 字节。它是**自包含**的：zone 定义与引用在同一个文件、同一上下文，回滚 = 删一个文件 + reload，不依赖 site 的渲染顺序，也不依赖其它片段是否存在。
> **本条 `limit_conn kore_waf_conn 50;` 是订正后的正确形态**（2026-11-30：此前写作 `limit_conn zone=kore_waf_conn 50;`，容器实测报 `[emerg] zero size shared memory zone "zone=kore_waf_conn"`）。

## 附录 C：A-2 指令形态逐条 `nginx -t` 实测记录（2026-11-30）

**方法**：一次性 `nginx:alpine` 容器（nginx/1.31.9），每个用例只挂载一个最小 `conf.d` 目录，`docker run --rm --entrypoint nginx -v <case>:/etc/nginx/conf.d:ro nginx:alpine -t`；不装宿主 nginx、不开 VM、容器与临时目录用后即删。

| # | 最小片段（定义 + 引用） | 表里形态 | `nginx -t` | 结论 |
| --- | --- | --- | --- | --- |
| c01 | `limit_req_zone $binary_remote_addr zone=kore_waf_cc:10m rate=10r/s;` + `limit_req zone=kore_waf_cc;` | 一致 | **0** | r/s 合法 |
| c02 | 同上，`rate=60r/m` | 一致 | **0** | r/m 合法 |
| c03 | `limit_req_zone $binary_remote_addr zone=kore_waf_cc:10m;`（**无 rate**） | 原文「恰好 2–3 个 token」 | **1** `invalid number of arguments in "limit_req_zone" directive` | **笔误②**：恰好 3 个参数，已订正 |
| c04 | `limit_conn_zone $binary_remote_addr zone=kore_waf_conn:10m;` + `limit_conn kore_waf_conn 50;` | 一致（订正后） | **0** | 正确形态 |
| c05 | `limit_req zone=<名>;` | 一致 | **0** | 无 burst/nodelay 合法 |
| c06 | `limit_req zone=<名> burst=20;` | 一致 | **0** | |
| c07 | `limit_req zone=<名> burst=20 nodelay;` | 一致 | **0** | P0 目标形态 |
| c08 | `limit_req zone=<名> nodelay;` | 一致 | **0** | |
| c09 | `limit_req zone=<名> nodelay burst=20;`（倒序） | 策略要求规范顺序 | **0** | nginx 允许倒序 → 顺序是我们**策略** |
| c10 | `limit_req zone=<名> burst=0;` | 策略 1..1000 | **1** `invalid burst value "burst=0"` | nginx 本身要求 ≥1，与策略同向 |
| c11 | `limit_req_status 429;` | 允许 429/503 | **0** | |
| c12 | `limit_conn_status 429;` | 允许 429/503 | **0** | |
| c13 | `limit_req_status 200;` | 只允许 429/503 | **1** `value must be between 400 and 599` | nginx 放宽到 400–599，429/503 是**策略收窄** |
| c14 | **同文件**：`limit_req zone=<名>;` 在前、`limit_req_zone …` 在后 | 要求"先定义后引用" | **0** | nginx **不要求**顺序 → 自包含是**策略** |
| c15 | **跨文件** `10-def.conf` 定义 / `20-use.conf` 引用 | 自包含 | **0** | 跨文件可用 |
| c16 | **跨文件** `10-use.conf` 引用 / `20-def.conf` 定义 | 自包含 | **0** | 跨文件也可后定义 → 自包含是**策略** |
| c17 | `limit_conn zone=kore_waf_conn 50;` | 原文 `zone=<名> <1..10000>` | **1** `zero size shared memory zone "zone=kore_waf_conn"` | **笔误①**（已订正） |
| c18 | key `$request_uri` | 只许 `$binary_remote_addr` | **0** | key 限制是**策略** |
| c19 | key `$server_name` | 同上 | **0** | 同上 |
| c20 | `zone=cc:10m` + `limit_req zone=cc;`（无 `kore_waf_` 前缀） | 必须 `kore_waf_` 前缀 | **0** | 前缀是**策略** |
| c21 | `zone=kore_waf_cc:20m`（>16m） | ≤16m | **0** | 上限是**策略**（共享内存预算） |
| c22 | **附录 B 订正后的 6 条基准片段** | 一致 | **0** | P0 目标产物合法 |
| c23 | 附录 B **原文**（含 `limit_conn zone=…`） | — | **1** | 复现笔误①，证明订正必要 |
| c24 | `limit_req zone=kore_waf_cc;` 但全配置**无定义** | 要求已定义 | **1** `zero size shared memory zone "kore_waf_cc"` | 未定义引用必炸（与 c14/c16 组合=顺序无关、存在性有关） |
| c25 | `limit_conn kore_waf_conn 50;` 无定义 | 同上 | **1** `zero size shared memory zone "kore_waf_conn"` | 同上 |
| c26 | `limit_req_status 499;` | 只允许 429/503 | **0** | 400–599 内均合法 |
| c27 | `limit_req zone=<名> burst=1;` | 1..1000 | **0** | 下界合法 |
| c28 | 同名 zone **重复定义**（同 key） | 重名拒绝 | **1** `limit_req_zone "kore_waf_cc" is already bound to key "$binary_remote_addr"` | 与 R-DIR-07 同向 |
| c29 | `limit_conn kore_waf_conn 0;` | 1..10000 | **1** `invalid number of connections "0"` | 与策略同向 |
| c30 | `rate=0r/s` | 1..1000 | **1** `invalid rate "rate=0r/s"` | 与策略同向 |
| c31 | `rate=1001r/s` | 1..1000 | **0** | 上限是**策略** |
| c32 | `rate=10r/h` | 只 r/s、r/m | **1** `invalid rate "rate=10r/h"` | 与 R-DIR-01 一致（支撑反例 I-08） |
| c33 | `limit_conn kore_waf_conn 1;` | 1..10000 | **0** | 下界合法 |

**三条可复用的结论**（实现时必须自己判，别指望 nginx 报错）：
1. **语法面 vs 策略面要分清**：`c09/c13/c14/c16/c18/c19/c20/c21/c31` 全是 nginx 接受但我们收窄的项；这些若只靠 `nginx -t` 兜底，会写出「校验形同虚设」的假安全。
2. **"引用必须先定义"不是 nginx 规则**（c14/c16 exit 0），但**未定义必炸**（c24/c25 exit 1）——所以我们的自包含校验要判"存在性 + 本片段内出现过"，不能判"行的先后"。
3. **只有 2 处真笔误**（c03 参数个数、c17 `limit_conn zone=` 前缀），其余形态与表一致；`r/h`、`burst=0`、`conn 0`、`rate=0`、重名 zone 五类由 nginx 自己拦，与策略同向，可作为第二道兜底。

> 复跑方式（约 40s，20+ 容器）：按本表每行造一个 `conf.d` 目录，`docker run --rm --entrypoint nginx -v $PWD/<case>:/etc/nginx/conf.d:ro nginx:alpine -t`；`echo $?` 即判据。
