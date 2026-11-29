// Package cnsites decides which hosts bypass the WARP tunnel and use the
// direct (local) network instead.
//
// Why: the 0.3.0 field logs show a China-based user whose machine sends
// 360 Antivirus updates, ad trackers (mediav), Aliyun telemetry, MSN/Bing
// China CDNs and similar domestic traffic through WARP — where it mostly
// fails on the lossy cross-border path and floods half the log. Those
// hosts are reachable — and fast — on the direct network, so sending them
// through the tunnel costs reliability and bandwidth for nothing.
//
// Safety rule: only KNOWN-domestic suffixes are bypassed, plus the .cn
// TLD. Censored or unknown domains are never bypassed, so the feature
// cannot weaken anti-censorship for anything that needs the tunnel.
// Literal-IP hosts are never bypassed here either (no GeoIP table on
// board); they keep using the tunnel.
//
// The match is a plain suffix match: host equals the entry or ends with
// "." + entry, so *.f.360.cn is covered by the f.360.cn entry.
package cnsites

import (
        "net/netip"
        "strings"
        "sync/atomic"
)

// suffixes is the embedded curated list (kept deliberately compact —
// majors first, then the domains seen failing in the field logs).
var suffixes = []string{
        // TLD: everything under China's own registry.
        "cn",

        // Cloud / big platforms.
        "aliyun.com", "aliyuncs.com", "alibaba-inc.com", "taobao.com", "tmall.com",
        "alipay.com", "jd.com", "360buyimg.com", "jcloudcs.com",
        "qq.com", "gtimg.com", "myqcloud.com", "qcloud.com", "tencent.com",
        "wechat.com", "weixin.com", "weixinbridge.com",
        "baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com", "baidubce.com",
        "netease.com", "163.com", "126.com", "netease.im", "youdao.com",
        "bilibili.com", "bilivideo.com", "hdslb.com", "biliapi.net",
        "bytedance.com", "byteimg.com", "pstatp.com", "toutiao.com", "snssdk.com",
        "douyin.com", "douyinpic.com", "douyinvod.com", "volces.com", "volccdn.com",
        "zhihu.com", "zhimg.com",
        "xiaomi.com", "mi.com", "miui.com", "xiaomi.net",
        "huawei.com", "hicloud.com", "vmall.com", "hwccpc.com",
        "oppo.com", "vivo.com", "meizu.com",
        "meituan.com", "dianping.com", "ele.me",
        "ctrip.com", "qunar.com", "ly.com",
        "suning.com", "dangdang.com", "vip.com", "vipstatic.com",
        "kuaishou.com", "yximgs.com",
        "youku.com", "iqiyi.com", "qiyipic.com", "sohu.com", "itc.cn", "sohucs.com",
        "sogou.com", "sogoucdn.com",
        "cctv.com", "xinhuanet.com", "people.com.cn",
        "chinanews.com", "eastday.com", "ifeng.com", "phoenixtv.com",

        // Security / utilities seen in the field logs.
        "360.cn", "360safe.com", "f.360.cn", "qihoo.com", "qihoo.net", "360totalsecurity.com",
        "mediav.com", "g.360.cn",

        // Microsoft / other CDNs with mainland delivery nodes.
        "msn.cn", "bing.com", "bing.net", "azureedge.net", "msedge.net", "microsoftedgeinsider.com",
        "windowsupdate.com", "windows.com", "office.com", "office.net", "live.com", "microsoft.com",

        // AI / developer services hosted in China.
        "chatglm.cn", "bigmodel.cn", "zhipuai.cn", "deepseek.com", "moonshot.cn",
        "modelscope.cn", "dashscope.com", "z.ai",

        // misc domestic services.
        "ke.com", "lianjia.com", "12306.cn", "gov.cn",
}

var hits atomic.Int64

// Match reports whether host should go direct instead of through the
// tunnel. IP-literal hosts are never matched (no GeoIP on board).
func Match(host string) bool {
        h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
        if h == "" {
                return false
        }
        // Never bypass loopback / link-local / literals — only names.
        if _, err := netip.ParseAddr(h); err == nil {
                return false
        }
        for _, s := range suffixes {
                if h == s || strings.HasSuffix(h, "."+s) {
                        return true
                }
        }
        return false
}

// Count returns how many connections were bypassed so far (UI counter).
func Count() int64 { return hits.Load() }

// NoteHit counts one bypassed connection.
func NoteHit() { hits.Add(1) }
