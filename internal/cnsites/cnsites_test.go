package cnsites

import "testing"

func TestMatchDomestic(t *testing.T) {
	// The hosts that flooded the 0.3.0 field log.
	yes := []string{
		"pconf.f.360.cn", "wp.safe.360.cn", "s.f.360.cn", "qurl.f.360.cn",
		"track-sp.mediav.com", "pw.mediav.com",
		"j2c03hoppk-default-cn.rum.aliyuncs.com",
		"api.msn.cn", "srtb.msn.cn",
		"ts4.tc.mm.bing.net", "edge.microsoft.com", "go.microsoft.com",
		"www.baidu.com", "sdata.chatglm.cn", "chat.deepseek.com",
		"zcode.z.ai", "gator.volces.com",
		"cn.bing.com", // .cn TLD
		"WP.SAFE.360.CN.", // case + trailing dot
	}
	for _, h := range yes {
		if !Match(h) {
			t.Errorf("expected Match(%q) = true", h)
		}
	}
}

func TestNeverBypassForeignOrUnknown(t *testing.T) {
	no := []string{
		"www.google.com", "www.google.com.hk", "youtube.com",
		"content-autofill.googleapis.com", "accounts.google.com",
		"s.clarity.ms", "sb.scorecardresearch.com",
		"example.com", "", "localhost", "api.phasmavpn.com",
		"ada18980.itch.io", "connectivitycheck.gstatic.com",
		"notcn.example.org", // a .org must not be caught by "cn"
	}
	for _, h := range no {
		if Match(h) {
			t.Errorf("expected Match(%q) = false", h)
		}
	}
}

func TestNeverMatchIPLiterals(t *testing.T) {
	for _, h := range []string{"101.199.253.41", "101.198.0.109", "::1", "1.1.1.1"} {
		if Match(h) {
			t.Errorf("IP literal %q must not be bypassed", h)
		}
	}
}
