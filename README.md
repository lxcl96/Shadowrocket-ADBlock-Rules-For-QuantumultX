# Shadowrocket-ADBlock-Rules-For-QuantumultX

把 [Johnshall/Shadowrocket-ADBlock-Rules-Forever](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever) 的 Shadowrocket 规则，每天自动转换成 Quantumult X（圈 X）能用的规则。

上游每天北京时间 8:00 重建，本仓库每天 08:30（北京时间）用 GitHub Actions 自动同步、转换、提交。也可以在 Actions 里点 Run workflow 手动跑一次。

## 圈 X 里怎么用

在 Quantumult X 的 `[filter_remote]` 里加一条，选其中一个就行：

```
https://raw.githubusercontent.com/lxcl96/Shadowrocket-ADBlock-Rules-For-QuantumultX/main/rules/qx_top500_banlist_ad.list, tag=黑名单+去广告, update-interval=86400, opt-parser=false, enabled=true
```

注意：这些 `.list` 文件里每条规则自带策略（`proxy / direct / reject`），订阅时**不要加 `force-policy`**，它会覆盖文件里的策略。比如黑名单的兜底是 `final, direct`，加了 `force-policy=proxy` 就会全部走代理，黑名单就失效了；去广告的 `reject` 也会被改成走代理，广告就拦不住了。

常用规则对照（`rules/` 目录下都有 `.list` 和完整 `.conf` 两种）：

| 圈 X 文件 | 对应上游 | 说明 |
|---|---|---|
| `qx_top500_banlist_ad.list` | `sr_top500_banlist_ad.conf` | 黑名单 + 去广告，默认直连 |
| `qx_top500_whitelist_ad.list` | `sr_top500_whitelist_ad.conf` | 白名单 + 去广告，默认代理 |
| `qx_top500_banlist.list` | `sr_top500_banlist.conf` | 黑名单，不含广告过滤 |
| `qx_top500_whitelist.list` | `sr_top500_whitelist.conf` | 白名单，不含广告过滤 |
| `qx_cnip_ad.list` | `sr_cnip_ad.conf` | 国内外划分 + 去广告 |
| `qx_cnip.list` | `sr_cnip.conf` | 国内外划分 |
| `qx_direct_banad.list` | `sr_direct_banad.conf` | 全局直连 + 去广告 |
| `qx_proxy_banad.list` | `sr_proxy_banad.conf` | 全局代理 + 去广告 |
| `qx_backcn_ad.list` | `sr_backcn_ad.conf` | 回国规则 + 去广告 |
| `qx_backcn.list` | `sr_backcn.conf` | 回国规则 |
| `qx_ad_only.list` | `sr_ad_only.conf` | 仅去广告，可和其他规则联用 |
| `qx_adb.list` | `sr_adb.conf` | 去广告（上游 sr_adb） |
| `qx_lazy.list` | `lazy.conf` | 懒人配置（仅分流规则，节点需自己加） |
| `qx_lazy_group.list` | `lazy_group.conf` | 懒人配置含策略组（仅分流规则） |

`.conf` 是完整配置，带 `[filter_local] / [rewrite_local] / [mitm] / [dns]`，可直接导入圈 X 参考；日常订阅建议用 `.list`。

## 转换规则

- `DOMAIN-SUFFIX → host-suffix`，`DOMAIN → host`，`DOMAIN-KEYWORD → host-keyword`
- `IP-CIDR` 里带 `:` 的转成 `ip6-cidr`，其余还是 `ip-cidr`
- `GEOIP → geoip`，`FINAL → final`，`GEOIP` 的 `no-resolve` 保留
- `USER-AGENT` 的策略取最后一项，值里含逗号也不会被切碎
- 重复规则去重，保留第一次出现的；去重不区分大小写（user-agent 除外）
- 策略统一小写：`proxy / direct / reject`
- 上游唯一的 `RULE-SET`（AppleNews）会抓 QuantumultX 版列表展开写进去，不留 Shadowrocket 引用
- `[URL Rewrite]` 转成 `[rewrite_local]`，`[MITM]` 的 hostname 保留

## 本地跑

```bash
python3 -m unittest discover -s tests -v  # 先跑转换测试
python3 sync.py
# 生成 rules/qx_*.list 和 rules/qx_*.conf
```

## 限制与注意

- **GitHub 单文件上限 100MB**：最大的文件是 `qx_lazy_group.conf`，约 5.1MB；`rules/` 现在共 28 个文件、58.5MB，远没到上限。
- **仓库体积**：GitHub 建议仓库小于 1GB。现在 58.5MB 没问题，但每天同步提交会让 git 历史持续变大，长期要留意，必要时清理历史。
- **Actions 定时任务**：公开仓库免费分钟不限。但 GitHub 有个规则：仓库 60 天没有任何活动，定时任务会被自动停用。本仓库上游几乎每天更新、几乎每天都有提交，正常不会触发；万一停了，手动跑一次或 push 一下就能恢复。
- **圈 X 端**：官方没有公布单条远程规则的数量上限。实测 `qx_top500_banlist_ad.list` 有 88,007 条、3.3MB，已验证可用，订阅几万条规则的大列表是常见做法。但首次加载解析要几秒，规则越多越慢、越占内存，建议只订阅需要的一两条，别 14 条全订。
- **上游依赖**：上游改名、删文件、改语法，会导致对应文件同步失败（单个文件失败不中断其余文件，会打印 FAIL）。圈 X 不支持 `URL-REGEX`、`IP-ASN` 这类规则，转换时会保留成注释并打印 WARN（lazy 两个文件各跳过 28 条，来自展开的规则集），不会静默丢弃；解析不了的规则同样保留成注释并计数。
- **同步失败会标红**：单个文件下载失败、RULE-SET 展开下载失败、转出 0 条、输出校验不过、或规则数异常（比上次减少一半以上、暴涨一倍以上、不支持/解析失败占比超过 10%）时，保留旧文件不提交，Actions 那次运行标红；成功的其余文件仍会正常提交。不完整的展开结果不会当作正常结果发布。
- **数量保护的出口**：如果上游合理地大幅增删规则，定时任务会一直标红；确认上游变化无误后，在 Actions 里手动跑一次并勾选 force_accept，就接受新版本（0 条和输出校验失败仍然不接受）。
- **文件清单自动发现**：每次同步先从上游拉取文件清单，上游新增文件会自动同步；上游删掉的文件，对应的圈 X 文件也会被删掉，不会留下过期规则。清单拉取失败、或清单明显不完整（缺了 3 个以上已知文件）时，用内置的 14 个文件继续跑且不删任何文件，防止一次异常响应误删规则。
- **下载重试**：下载失败会重试 3 次（404/403 直接失败），RULE-SET 展开下载重试 2 次；`FINAL` 后面没写策略时默认直连。
- **转换测试**：`tests/test_convert.py` 固定了转换映射，workflow 每次同步前都会先跑测试，映射改错了发不出去。
- **信任假设**：规则内容完全来自上游，本仓库只做格式转换，不做内容审查；`[URL Rewrite]`、`[MITM]` 原样搬运，安全性取决于上游仓库未被投毒。
- **`.conf` 的默认值**：DNS 默认是阿里 DoH 与腾讯 DoH，改 `convert.py` 顶部的 `DNS_SERVERS` 就能换。
- **规则条数**：每条以当天上游为准，各文件头部的 `# Rules:` 就是实际条数，不用记固定数字。

## 致谢 / 来源

规则内容全部来自上游 Johnshall/Shadowrocket-ADBlock-Rules-Forever，本仓库只做格式转换和自动同步，不改规则本身。原始作者及引用见上游 README。
