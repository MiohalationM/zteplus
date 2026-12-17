package core

import "strings"

// Scenes mirrors config.SiteScenes without importing the config package, which
// keeps core dependent on model only.  "" is the shipped default; "proxy"
// switches the whole service onto the proxy exit.
type Scenes struct {
	Apple     string
	Microsoft string
	Steam     string
}

// SceneRule is one active grey-zone rule group.  The console renders the
// backend's own descriptors so the diagnostic preview can never drift from the
// generated rules.
type SceneRule struct {
	ID      string
	Label   string
	Mode    string // default | proxy
	Target  string // DIRECT | PROXY
	Domains []string
}

func fields(list string) []string { return strings.Fields(list) }

// The curated lists live here so BuildConfig, the DNS anti-pollution filter and
// the console preview share one source of truth.
const (
	appleDirectDomains = `icloud.com.cn icloud-content.com aaplimg.com cdn-apple.com mzstatic.com
apple-cloudkit.com appstore.com itunes.apple.com swcdn.apple.com swdist.apple.com
updates-http.cdn-apple.com iosapps.itunes.apple.com osxapps.itunes.apple.com
push.apple.com apple.com.cn`

	appleProxyDomains = `apple.com icloud.com icloud-content.com aaplimg.com cdn-apple.com
mzstatic.com itunes.apple.com me.com apple-cloudkit.com appstore.com`

	microsoftDirectDomains = `windowsupdate.com update.microsoft.com download.microsoft.com
msftconnecttest.com msftncsi.com officecdn.microsoft.com
officecdn.microsoft.com.edgesuite.net live.com sharepoint.com 1drv.com
xboxlive.com microsoft.cn msn.cn`

	microsoftProxyDomains = `microsoft.com live.com onedrive.com 1drv.com sharepoint.com
office.com office365.com bing.com msn.com xboxlive.com windowsupdate.com`

	steamDirectDomains = `steamcontent.com steamserver.net dl.steam.clngaa.com
dl.steam.ksyna.com st.dl.bscstorage.net st.dl.eccdnx.com st.dl.pinyuncloud.com
media.st.dl.eccdnx.com`

	steamProxyDomains = `store.steampowered.com steamcommunity.com api.steampowered.com
checkout.steampowered.com help.steampowered.com login.steampowered.com`

	steamAllProxyDomains = `steampowered.com steamcommunity.com steamstatic.com
steamcontent.com steamserver.net`
)

// sceneDescriptors is the single ordered description of every active scene.
// Steam's default splits into a proxied store/community group plus a direct
// download group; "proxy" collapses both into one group.
func sceneDescriptors(sc Scenes) []SceneRule {
	apple, microsoft, steam := strings.ToLower(sc.Apple), strings.ToLower(sc.Microsoft), strings.ToLower(sc.Steam)
	out := make([]SceneRule, 0, 4)
	if apple == "proxy" {
		out = append(out, SceneRule{ID: "apple", Label: "Apple 全部代理", Mode: "proxy", Target: "PROXY", Domains: fields(appleProxyDomains)})
	} else {
		out = append(out, SceneRule{ID: "apple", Label: "Apple 国内加速", Mode: "default", Target: "DIRECT", Domains: fields(appleDirectDomains)})
	}
	if microsoft == "proxy" {
		out = append(out, SceneRule{ID: "microsoft", Label: "Microsoft 全部代理", Mode: "proxy", Target: "PROXY", Domains: fields(microsoftProxyDomains)})
	} else {
		out = append(out, SceneRule{ID: "microsoft", Label: "Microsoft 国内加速", Mode: "default", Target: "DIRECT", Domains: fields(microsoftDirectDomains)})
	}
	if steam == "proxy" {
		out = append(out, SceneRule{ID: "steam", Label: "Steam 全部代理", Mode: "proxy", Target: "PROXY", Domains: fields(steamAllProxyDomains)})
	} else {
		out = append(out,
			SceneRule{ID: "steam-store", Label: "Steam 商店/社区", Mode: "default", Target: "PROXY", Domains: fields(steamProxyDomains)},
			SceneRule{ID: "steam-download", Label: "Steam 游戏下载加速", Mode: "default", Target: "DIRECT", Domains: fields(steamDirectDomains)},
		)
	}
	return out
}

// SceneDescriptors exposes the active scene rules for the console preview.
func SceneDescriptors(sc Scenes) []SceneRule { return sceneDescriptors(sc) }

// SceneRules renders the DOMAIN-SUFFIX rules for the active scenes in order.
func SceneRules(sc Scenes) []string {
	var rules []string
	for _, scene := range sceneDescriptors(sc) {
		for _, domain := range scene.Domains {
			rules = append(rules, "DOMAIN-SUFFIX,"+domain+","+scene.Target)
		}
	}
	return rules
}

// SceneProxyDomains lists the scene domains that must resolve through the
// overseas anti-pollution path.
func SceneProxyDomains(sc Scenes) []string {
	var out []string
	for _, scene := range sceneDescriptors(sc) {
		if scene.Target == "PROXY" {
			out = append(out, scene.Domains...)
		}
	}
	return out
}

// SceneDirectDomains lists the scene domains that must resolve through the
// domestic direct path so domestic CDN acceleration is preserved.
func SceneDirectDomains(sc Scenes) []string {
	var out []string
	for _, scene := range sceneDescriptors(sc) {
		if scene.Target == "DIRECT" {
			out = append(out, scene.Domains...)
		}
	}
	return out
}
