# Shadowrocket-ADBlock-Rules-For-QuantumultX

把 [Johnshall/Shadowrocket-ADBlock-Rules-Forever](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever) 的 Shadowrocket 规则，每天自动转换成 Quantumult X（圈 X）能用的规则。

上游每天北京时间 8:00 重建，本仓库每天 08:30（北京时间）用 GitHub Actions 自动同步、转换、提交。也可以在 Actions 里点 Run workflow 手动跑一次。

## 圈 X 里怎么用

在 Quantumult X 的 `[filter_remote]` 里加一条，选其中一个就行：

```
https://raw.githubusercontent.com/lxcl96/Shadowrocket-ADBlock-Rules-For-QuantumultX/main/rules/qx_top500_banlist_ad.list, tag=黑名单+去广告, force-policy=proxy, update-interval=86400, opt-parser=false, enabled=true
```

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
- `GEOIP → geoip`，`FINAL → final`
- 策略统一小写：`proxy / direct / reject`
- 上游唯一的 `RULE-SET`（AppleNews）会抓 QuantumultX 版列表展开写进去，不留 Shadowrocket 引用
- `[URL Rewrite]` 转成 `[rewrite_local]`，`[MITM]` 的 hostname 保留

## 本地跑

```bash
python3 sync.py
# 生成 rules/qx_*.list 和 rules/qx_*.conf
```

## 致谢 / 来源

规则内容全部来自上游 Johnshall/Shadowrocket-ADBlock-Rules-Forever，本仓库只做格式转换和自动同步，不改规则本身。原始作者及引用见上游 README。
