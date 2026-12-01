package core

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/oboo/moho/internal/devnet"
	"github.com/oboo/moho/internal/i18n"
	"github.com/oboo/moho/internal/provider"
	"github.com/oboo/moho/internal/routes"
)

// LocalDNSPort is where the core's resolver listens on this Mac, when it
// has one and devices on the LAN don't use it. A development build moves
// it, to run beside the released app.
var LocalDNSPort = 1053

// NodeSep separates a node's own name from the provider marker Moho appends
// (mihomo would otherwise see duplicate names across providers). Display
// names cut at it.
const NodeSep = "​‹"

// ProbeGroup is the selector the location probe points at a node.
const ProbeGroup = "MOHO-PROBE"

// ProviderRef is an enabled provider and its file.
type ProviderRef struct {
	ID   string
	Path string
	// Hidden are nodes the user removed, by their names in the file: the
	// core leaves them out.
	Hidden []string
	// Only, when not nil, are the one node a composite node takes from the
	// file, by its name there: the core leaves out every other.
	Only []string
	// Via, when set, is the group its nodes dial out through: a composite
	// node's entry (EntryGroup).
	Via string
	// Payload, when set, are its nodes as the core is to read them in place
	// of the file: a config with inline proxy-providers, whose nodes the
	// core never looks for in a file's `proxies`.
	Payload []map[string]any
}

// Entry is the hidden group a composite node dials out through: one node
// of a provider, or the fastest of some of them.
type Entry struct {
	ID       string // the composite node's provider
	Provider string // whose nodes are the entry
	// Nodes are the entry's candidates by their names in that provider's
	// file: the one node for a fixed entry. None is no way out at all.
	Nodes   []string
	Fastest bool
}

// EntryGroup is the name of composite node id's entry group.
func EntryGroup(id string) string { return "bowel-entry-" + id }

// RuleSetRef is a rule set whose file is there to be read.
type RuleSetRef struct {
	ID       string
	Path     string
	Behavior string
}

// Input is everything the runtime config is made of.
type Input struct {
	Providers []ProviderRef
	// Entries are the composite nodes' entries, one for each provider that
	// has a Via. Its Provider is one of Providers.
	Entries   []Entry
	RuleSets  []RuleSetRef // a set with no entry here has no rule: the core refuses a RULE-SET it can't find
	Routes    []routes.Route
	UserRules []routes.UserRule // each with its route group, in the order of the list (routes.Lines)
	Mode      string
	MixedPort int
	AllowLan  bool
	Tun       bool
	Gateway   bool // LAN devices use this Mac as gateway and DNS (needs Tun): the resolver answers them on port 53, with fake IPs
	// Port53Taken is port 53 already answered by a server that is not this
	// core when the gateway is turned on: a router's dnsmasq, or
	// systemd-resolved's stub. The resolver then listens on this machine's
	// local port instead of the LAN's, where TUN's hijack still sends what it
	// takes over. Devices that point their DNS here get that other server's
	// answers, so no fake IPs, and the per-domain rules and the lock don't
	// reach them.
	Port53Taken bool
	LogLevel    string
	TestURL     string
	MainURLs    map[string]string // route id → what its automatic group tests; TestURL where absent
	// Scopes are the nodes a route's automatic group may pick from, by
	// route id; every node where absent. An empty list is no node at all:
	// a range is never widened on its own.
	Scopes map[string][]string
	// Orders are the nodes of a route's fallback group, first preferred,
	// by route id. Routes absent have no such group.
	Orders     map[string][]string
	ProbePort  int
	Controller map[string]any

	// Dev keeps the machine's own networks off the proxy; see devnet.
	Dev devnet.Overlay
	// Devices are the gateway's devices with a route of their own
	// (devices.go): the app gives them only while the gateway is in effect.
	Devices []DeviceRoute

	// IPv6Usable is what Options.IPv6 Auto found of the current network.
	IPv6Usable bool

	// Imported, when set, is the routing to use instead of Routes: a
	// provider's own nodes, groups and rules. UserRules and RuleSets, which
	// name route groups it doesn't have, are left out with the rest.
	Imported *Imported

	// Guard is takeover turned off while a route group has the exit lock:
	// the system proxy still points at the core, which sends everything
	// direct but the locked groups' traffic, which it refuses.
	Guard bool

	// Options are the 设置 window's; zero values fall back to Moho's.
	Options
}

// locks says whether the exit lock is on for one of bowel's own route
// groups. A provider's routing has none of them.
func (in Input) locks() bool { return in.Imported == nil && routes.AnyLocked(in.Routes) }

// guarding says whether the core is to refuse the locked groups' traffic.
func (in Input) guarding() bool { return in.Guard && in.locks() }

func providerName(id string) string { return "p-" + id }

// providerOf is the provider a node's full name says it came from.
func providerOf(node string) string {
	if i := strings.LastIndex(node, NodeSep); i >= 0 {
		return node[i+len(NodeSep):]
	}
	return ""
}

// exactly is a group filter that keeps just these node names. mihomo
// splits a filter at backticks, so one in a name is matched by any
// character.
func exactly(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = strings.ReplaceAll(regexp.QuoteMeta(n), "`", ".")
	}
	return "^(?:" + strings.Join(quoted, "|") + ")$"
}

// excludeFilter is what provider p leaves out: the entries that only carry
// information, then the nodes the user removed. The core splits it on
// backticks and leaves out what any part matches; it matches the names as
// the file has them, before the override adds the provider's suffix. Each
// removed name matches literally and whole: a backtick is written \x60, not
// as one (it would split the filter) nor as "." (it would match any
// character), and the end is \z, as $ would also match before a final
// newline.
func excludeFilter(p ProviderRef) string {
	if len(p.Hidden) == 0 {
		return provider.InfoPattern
	}
	return provider.InfoPattern + "`" + hiddenPattern(p.Hidden)
}

// hiddenPattern is one part of an exclude-filter that matches each of names
// literally and whole (excludeFilter says how).
func hiddenPattern(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = strings.ReplaceAll(regexp.QuoteMeta(n), "`", `\x60`)
	}
	return "^(?:" + strings.Join(quoted, "|") + `)\z`
}

// withTarget puts the target before a rule's trailing options:
// "GEOIP,CN,no-resolve" + DIRECT → "GEOIP,CN,DIRECT,no-resolve".
func withTarget(rule, target string) string {
	if r, ok := strings.CutSuffix(rule, ",no-resolve"); ok {
		return r + "," + target + ",no-resolve"
	}
	return rule + "," + target
}

// BuildConfig writes the mihomo config: one file proxy-provider per enabled
// provider, a selector per route with the groups it can point at (an
// automatic url-test one, and a fallback one if it has an order), every
// rule in the order of the route list after the developer networks' own
// (and the user's inside them), and a listener bound to the probe group.
func BuildConfig(in Input) ([]byte, error) {
	o := in.Options.Clone()
	o.Fill()
	// False also takes IPv6 off the TUN: the core then gives it no address,
	// and without one it doesn't route 2000::/3 or the rest of ::/0.
	ipv6 := o.IPv6.Enabled(in.IPv6Usable)
	// That IPv6 goes around the TUN, and with it around the exit lock: an
	// app that finds an IPv6 address by itself (its own DoH, an address it
	// knows) connects over this machine's network. So while a group is
	// locked under TUN, the TUN takes IPv6 too, and it meets the rules as
	// IPv4 does: a locked group's goes by the node or not at all, the rest
	// where it went before, out of this machine. DNS still answers no IPv6
	// addresses while IPv6 is off (the dns section's ipv6), so that apps
	// keep to IPv4 as they did. Off, IPv6 isn't probed, so whether this
	// network has it is unknown here; without it nothing more gets out.
	coreIPv6 := ipv6 || ipv6Leaks && in.Tun && in.locks()
	dev := in.Dev
	// The core ignores rules outside rule mode, and with them the way to
	// this machine's own networks; see rulesFor.
	// So does it the exit lock's: a locked group's rules hold in every mode.
	mode := in.Mode
	if !dev.Empty() || in.locks() {
		mode = "rule"
	}
	cfg := map[string]any{
		"mixed-port":          in.MixedPort,
		"allow-lan":           in.AllowLan,
		"mode":                mode,
		"log-level":           in.LogLevel,
		"ipv6":                coreIPv6,
		"unified-delay":       o.UnifiedDelay,
		"tcp-concurrent":      o.TCPConcurrent,
		"find-process-mode":   o.FindProcess,
		"keep-alive-interval": o.KeepAliveInterval,
		"disable-keep-alive":  o.DisableKeepAlive,
		"profile":             map[string]any{"store-selected": true},
		"geodata-mode":        true,
		"geo-auto-update":     o.GeoAutoUpdate,
		"geo-update-interval": o.GeoUpdateInterval,
		"geox-url":            map[string]any{"geoip": o.GeoIPURL, "geosite": o.GeoSiteURL, "mmdb": o.MMDBURL},
	}
	if o.HTTPPort > 0 {
		cfg["port"] = o.HTTPPort
	}
	if o.SocksPort > 0 {
		cfg["socks-port"] = o.SocksPort
	}
	if in.AllowLan {
		cfg["lan-allowed-ips"] = o.LanAllowedIPs
	}
	if len(o.Authentication) > 0 {
		cfg["authentication"] = o.Authentication
		// This Mac (the system proxy, Moho's own probes) needs no password.
		cfg["skip-auth-prefixes"] = []string{"127.0.0.1/8", "::1/128"}
	}
	if o.Interface != "" {
		cfg["interface-name"] = o.Interface
	}
	if o.Fingerprint != "" {
		cfg["global-client-fingerprint"] = o.Fingerprint
	}
	for k, v := range in.Controller {
		if v != "" {
			cfg[k] = v
		}
	}
	// The dashboards' controller, unless Moho's own already took TCP.
	if own, _ := in.Controller["external-controller"].(string); own == "" && o.ExtController != "" {
		cfg["external-controller"] = o.ExtController
		cfg["secret"] = o.ExtSecret
	}
	hosts := map[string]any{}
	// The DNS servers in use that Moho knows the addresses of; the lines
	// below, the user's among them, replace these.
	servers := slices.Concat(o.Nameservers, o.Fallback, o.ProxyNameservers, o.DirectNameservers)
	if len(o.Nameservers) == 0 {
		servers = append(servers, DefaultNameservers...)
	}
	for _, list := range dnsPolicy(o.NameserverPolicy, dev.Policy) {
		servers = append(servers, list...)
	}
	for _, s := range servers {
		if host := nameserverHost(s); len(NameserverHosts[host]) > 0 {
			hosts[host] = NameserverHosts[host]
		}
	}
	for k, v := range dev.Hosts {
		hosts[k] = v
	}
	for _, h := range o.Hosts {
		if k, v, ok := Pair(h); ok {
			hosts[k] = v
		}
	}
	if len(hosts) > 0 {
		cfg["hosts"] = hosts
	}
	if len(dev.Outbounds) > 0 {
		var out []any
		for _, b := range dev.Outbounds {
			if b.Tsnet != nil {
				out = append(out, tsnetProxy(b.Name, *b.Tsnet))
				continue
			}
			out = append(out, map[string]any{"name": b.Name, "type": "direct", "interface-name": b.Iface})
		}
		cfg["proxies"] = out
	}
	if o.Sniff {
		sniffer := map[string]any{
			"enable": true, "override-destination": o.SniffOverride,
			"force-dns-mapping": o.SniffForceDNSMapping, "parse-pure-ip": o.SniffParsePureIP,
			"sniff": map[string]any{
				"HTTP": map[string]any{"ports": o.SniffHTTP},
				"TLS":  map[string]any{"ports": o.SniffTLS},
				"QUIC": map[string]any{"ports": o.SniffQUIC},
			},
			"skip-domain": o.SniffSkip,
		}
		if len(dev.SniffSkip) > 0 {
			sniffer["skip-dst-address"] = dev.SniffSkip
		}
		cfg["sniffer"] = sniffer
	}

	use := []string{}
	providers := map[string]any{}
	for _, p := range in.Providers {
		name := providerName(p.ID)
		use = append(use, name)
		override := map[string]any{"additional-suffix": NodeSep + p.ID}
		pv := map[string]any{
			"type":         "file",
			"path":         p.Path,
			"health-check": expecting(map[string]any{"enable": true, "url": in.TestURL, "interval": o.HealthInterval, "lazy": true}, in.TestURL),
			"override":     override,
			// Entries that only say how much traffic is left and the like
			// are no nodes (provider.InfoPattern), and nor are the ones
			// the user removed.
			"exclude-filter": excludeFilter(p),
		}
		if p.Payload != nil {
			delete(pv, "path")
			pv["type"], pv["payload"] = "inline", p.Payload
		}
		if p.Only != nil {
			// The filter sees the names as the file has them, before the
			// suffix; one that matches nothing leaves the provider empty.
			pv["filter"] = exactly(p.Only)
		}
		if p.Via != "" {
			// The core looks the name up among the top-level groups when
			// the node dials: an entry group, never one of the routes, so
			// that no chain can lead back to itself.
			override["dialer-proxy"] = p.Via
		}
		providers[name] = pv
	}
	var entries []any
	for _, e := range in.Entries {
		g := map[string]any{"name": EntryGroup(e.ID), "hidden": true, "use": []string{providerName(e.Provider)}}
		full := make([]string, len(e.Nodes))
		for i, n := range e.Nodes {
			full[i] = n + NodeSep + e.Provider
		}
		switch {
		case len(full) == 0:
			g["type"], g["proxies"] = "select", []string{"REJECT"}
			delete(g, "use")
		case e.Fastest:
			g["type"], g["filter"], g["url"], g["interval"], g["lazy"] = "url-test", exactly(full), in.TestURL, o.URLTestInterval, true
			// The same tolerance the route groups get: without it the core moves
			// to whatever answered a millisecond sooner.
			g["tolerance"] = o.URLTestTolerance
			expecting(g, in.TestURL)
		default:
			g["type"], g["filter"] = "select", exactly(full[:1])
		}
		entries = append(entries, g)
	}
	if len(providers) > 0 {
		cfg["proxy-providers"] = providers
	}

	withNodes := func(g map[string]any, extra ...string) map[string]any {
		if len(use) > 0 {
			g["use"] = use
		}
		if len(extra) > 0 || len(use) == 0 {
			if len(extra) == 0 {
				extra = []string{"DIRECT"}
			}
			g["proxies"] = extra
		}
		return g
	}
	var groups []any
	var rules []string
	var err error
	if im := in.Imported; im != nil {
		if groups, err = im.runtimeGroups(); err != nil {
			return nil, err
		}
		rules = importedRules(in.Mode, dev, im.Rules)
		if len(im.Proxies) > 0 {
			out, _ := cfg["proxies"].([]any)
			for _, p := range im.Proxies {
				out = append(out, p)
			}
			cfg["proxies"] = out
		}
		for name, p := range im.ProxyProviders {
			if _, taken := providers[name]; taken {
				return nil, fmt.Errorf(i18n.T("「%s」这个名字是 bowel 自己用的", "The name %s is bowel's own"), name)
			}
			providers[name] = p
			use = append(use, name) // the probe has to reach these nodes too
		}
		if len(providers) > 0 {
			cfg["proxy-providers"] = providers
		}
		if len(im.RuleProviders) > 0 {
			cfg["rule-providers"] = im.RuleProviders
		}
		if len(im.SubRules) > 0 {
			cfg["sub-rules"] = im.SubRules
		}
	} else if groups, rules, err = templateRouting(in, o, dev, cfg, use, withNodes); err != nil {
		return nil, err
	}
	// The entries are there under a provider's routing too: they name none
	// of its groups.
	groups = append(groups, entries...)
	groups = append(groups, withNodes(map[string]any{"name": ProbeGroup, "type": "select"}, "DIRECT"))
	cfg["proxy-groups"] = groups
	cfg["rules"] = rules
	listeners := []any{map[string]any{
		"name": "moho-probe", "type": "mixed", "listen": "127.0.0.1", "port": in.ProbePort, "proxy": ProbeGroup,
	}}
	// A provider's own routing has none of the route groups: there a port
	// names one of the config's own groups. One that names nothing that is
	// there stays closed. A port is the way in that the mixed port is, UDP
	// for SOCKS5 included; one open to the LAN has the mixed port's guards,
	// which the core gives every listener that has no users of its own.
	for _, e := range o.ExtraPorts {
		// A port is a way in to its group of its own, takeover or not.
		exit, ok := exitOf(in.Routes, e.Route, false)
		if im := in.Imported; im != nil {
			exit = e.Route
			_, ok = im.GroupOf(e.Route)
		}
		if ok {
			listen := "127.0.0.1"
			if e.Lan && in.AllowLan {
				listen = anyAddr()
			}
			listeners = append(listeners, map[string]any{
				"name": ExtraPortListener(e.Port), "type": "mixed", "listen": listen, "port": e.Port, "proxy": exit, "udp": true,
			})
		}
	}
	cfg["listeners"] = listeners

	if in.Tun {
		tun := map[string]any{
			"enable": true, "stack": o.TunStack, "auto-route": true, "auto-detect-interface": o.AutoDetectInterface,
			"strict-route": o.StrictRoute, "dns-hijack": o.DNSHijack, "mtu": o.TunMTU,
			"endpoint-independent-nat": o.EndpointIndependentNAT,
		}
		if o.TunDevice != "" {
			tun["device"] = o.TunDevice
		}
		if len(dev.TunExclude) > 0 {
			tun["route-exclude-address"] = dev.TunExclude
		}
		cfg["tun"] = tun
	}
	gateway := in.Tun && in.Gateway
	// The LAN asks this resolver for names, so fake IPs are the default: a
	// device that sets its own DNS then still goes by the rules' names. A
	// redir-host chosen on purpose is kept — the names still match through
	// the answers this resolver gave, which the core remembers.
	if gateway && o.DNSMode != "redir-host" {
		o.DNSMode = "fake-ip"
	}
	policy := dnsPolicy(o.NameserverPolicy, dev.Policy)
	// A locked group's names are asked by its node. A pattern the user or a
	// developer network gave exactly keeps its servers (addAbsent); a wider
	// one doesn't take a locked name, whose pattern is the more specific.
	locked := lockedDNS(in, o)
	switch {
	case in.Tun || o.DNS:
		dns := map[string]any{
			"enable": true, "ipv6": ipv6, "enhanced-mode": o.DNSMode,
			"default-nameserver": o.DefaultNameservers,
			"nameserver":         o.Nameservers,
			"use-hosts":          o.UseHosts,
			"use-system-hosts":   o.UseSystemHosts,
			"prefer-h3":          o.PreferH3,
			"respect-rules":      o.RespectRules,
		}
		if o.DNSMode == "fake-ip" {
			dns["fake-ip-range"] = o.FakeIPRange
			dns["fake-ip-filter"] = devnet.Merge(o.FakeIPFilter, dev.FakeIPFilter)
		}
		if len(o.Fallback) > 0 {
			dns["fallback"] = o.Fallback
		}
		// The system's own servers, unless bowel has set those to its
		// placeholder for TUN: then the network's, which it kept.
		local := []string{"system"}
		if in.Tun && len(dev.LocalDNS) > 0 {
			local = dev.LocalDNS
		}
		for _, pattern := range dev.SystemDNS {
			if _, ok := policy[pattern]; !ok {
				policy[pattern] = local
			}
		}
		addAbsent(policy, locked)
		if len(policy) > 0 {
			dns["nameserver-policy"] = policy
		}
		switch {
		case gateway && !in.Port53Taken:
			dns["listen"] = "0.0.0.0:53"
		case gateway, in.Tun:
			// Port 53 is someone else's: binding it would fail anyway, and
			// the resolver is still reachable where TUN's hijack sends what
			// it takes over.
			dns["listen"] = fmt.Sprintf("127.0.0.1:%d", LocalDNSPort)
		}
		directDNS(dns, o, local)
		cfg["dns"] = dns
	case len(dev.Policy) > 0:
		// Without a resolver of its own the core asks the system's servers
		// directly, which knows nothing of split DNS: this resolver is the
		// system's too, but for the domains that have servers of their own.
		addAbsent(policy, locked)
		dns := map[string]any{
			"enable": true, "ipv6": ipv6, "enhanced-mode": "normal", "nameserver": []string{"system"},
			"use-hosts": o.UseHosts, "use-system-hosts": o.UseSystemHosts, "nameserver-policy": policy,
		}
		directDNS(dns, o, nil)
		cfg["dns"] = dns
	default:
		// Neither TUN nor the built-in switch nor developer networks: the core
		// used to be given no resolver at all here. It needs one for the
		// nodes' own names, not only for the traffic's — a node whose server
		// is a domain cannot be dialled without it, and ECH asks DNS for its
		// config before the TLS handshake starts — so exactly those nodes
		// failed to test while every other provider was fine. Normal mode
		// answers with real addresses: with no tunnel there is nothing to map
		// fake ones back from.
		ns := o.Nameservers
		if len(ns) == 0 {
			ns = DefaultNameservers
		}
		dns := map[string]any{
			"enable": true, "ipv6": ipv6, "enhanced-mode": "normal", "nameserver": ns,
			"use-hosts": o.UseHosts, "use-system-hosts": o.UseSystemHosts,
		}
		addAbsent(policy, locked)
		if len(policy) > 0 {
			dns["nameserver-policy"] = policy
		}
		directDNS(dns, o, nil)
		cfg["dns"] = dns
	}
	if len(o.ProxyNameservers) > 0 {
		cfg["dns"].(map[string]any)["proxy-server-nameserver"] = o.ProxyNameservers
	}
	return yaml.Marshal(cfg)
}

// directDNS gives the connections that go direct servers of their own. The
// upstream ones answer for them otherwise, and a public server's answer is
// not always an address the network at hand can reach: a company's network
// may reach a site only at the addresses its own DNS gives. The policy still
// comes first, so split DNS keeps its servers. local stands for "system"
// where that is not the system's own: under TUN it is bowel's placeholder,
// a public server, and the network's own servers are what was meant (#241).
func directDNS(dns map[string]any, o Options, local []string) {
	if len(o.DirectNameservers) == 0 {
		return
	}
	servers := o.DirectNameservers
	if len(local) > 0 && !slices.Equal(local, []string{"system"}) {
		servers = nil
		for _, s := range o.DirectNameservers {
			if s == "system" {
				servers = devnet.Merge(servers, local)
			} else {
				servers = devnet.Merge(servers, []string{s})
			}
		}
	}
	dns["direct-nameserver"] = servers
	dns["direct-nameserver-follow-policy"] = true
}

// expecting gives g, a group or a health check that tests url, the statuses
// that count as an answer from it, where the site tells a refusal by its
// status (routes.Expected). A node the site turns away is then dead to
// that group: an automatic one doesn't choose it, and a locked one with no
// other is left with REJECT. Every test of the same URL must say the same,
// the app's own too, as the core keeps one result per node and URL.
func expecting(g map[string]any, url string) map[string]any {
	if e := routes.Expected(url); e != "" {
		g["expected-status"] = e
	}
	return g
}

// templateRouting is the groups and rules of Moho's own route groups.
func templateRouting(in Input, o Options, dev devnet.Overlay, cfg map[string]any, use []string, withNodes func(map[string]any, ...string) map[string]any) ([]any, []string, error) {
	var groups []any
	for _, r := range in.Routes {
		if r.OwnExit() {
			groups = append(groups, map[string]any{"name": routes.Group(r), "type": "select", "proxies": []string{"DIRECT"}})
		}
		if !r.NodeGroups() {
			continue
		}
		mainURL := in.MainURLs[r.ID]
		if mainURL == "" {
			mainURL = in.TestURL
		}
		auto := expecting(map[string]any{"name": routes.Auto(r), "type": "url-test", "url": mainURL, "interval": o.URLTestInterval, "tolerance": o.URLTestTolerance, "lazy": true}, mainURL)
		// A group the core finds no node in is given COMPATIBLE, which goes
		// direct: a subscription that failed to come down, or a node that is
		// gone from it, would let a locked group out. REJECT among its members
		// is what it is left with then; with a node that answers, the test
		// picks the node.
		if names, scoped := in.Scopes[r.ID]; !scoped && r.Locked {
			auto = withNodes(auto, "REJECT")
		} else if !scoped {
			auto = withNodes(auto)
		} else if len(names) == 0 {
			auto["proxies"] = []string{"REJECT"} // nothing in range: no way out, not another way out
		} else {
			auto["use"], auto["filter"] = use, exactly(names)
			if r.Locked {
				auto["proxies"] = []string{"REJECT"}
			}
		}
		groups = append(groups, auto)
		members := []string{routes.Auto(r)}
		if order, ok := in.Orders[r.ID]; ok {
			backup := expecting(map[string]any{"name": routes.Backup(r), "type": "fallback", "url": mainURL, "interval": o.URLTestInterval, "lazy": true}, mainURL)
			var steps []string
			for i, n := range order {
				step := routes.BackupStep(r, i)
				steps = append(steps, step)
				g := map[string]any{"name": step, "type": "select", "use": []string{providerName(providerOf(n))}, "filter": exactly([]string{n})}
				if r.Locked {
					// A step whose node is gone would be COMPATIBLE, which
					// goes direct and passes the fallback's test. A select
					// would take REJECT first; a test takes the node.
					g["type"], g["url"], g["interval"], g["lazy"], g["proxies"] = "url-test", mainURL, o.URLTestInterval, true, []string{"REJECT"}
					expecting(g, mainURL)
				}
				groups = append(groups, g)
			}
			if len(steps) == 0 {
				steps = []string{"REJECT"}
			}
			backup["proxies"] = steps
			groups = append(groups, backup)
			members = append(members, routes.Backup(r))
		}
		groups = append(groups, withNodes(map[string]any{"name": routes.Group(r), "type": "select"}, members...))
	}
	sets := map[string]any{}
	for _, s := range in.RuleSets {
		sets[routes.RuleSetProvider(s.ID)] = map[string]any{"type": "file", "behavior": s.Behavior, "format": "yaml", "path": s.Path}
	}
	if len(sets) > 0 {
		cfg["rule-providers"] = sets
	}
	// With the exit lock, rule mode's list is kept outside it too, and while
	// takeover is off (guard): a group that isn't locked sends its traffic
	// where the mode (or, off, no bowel) would, and a locked one's rules keep
	// their place, so that a group above it still comes first.
	guard := in.guarding()
	lockMode := in.locks() && (guard || in.Mode != "rule")
	other := modeTarget(in.Mode)
	if guard {
		other = "DIRECT"
	}
	// A rule of the user's inside a developer network goes before the
	// network's own, which go before every route group's: the interface
	// shows both at the top of the list.
	var mine, rest []string
	// The lines are taken group by group (Lines of one group is its part of
	// the list), for the devices with a route of their own: their rules go
	// in before the first group that holds for every device (heldFor), and
	// the held groups' lines further down are repeated for them there.
	devAt, held := -1, []heldLine{}
	for _, r := range routes.Listed(in.Routes) {
		if devAt < 0 && !heldFor(in.Routes, r.ID) {
			devAt = len(rest)
		}
		for _, l := range routes.Lines([]routes.Route{r}, in.UserRules) {
			if _, ok := sets[routes.RuleSetProvider(l.Set)]; l.Set != "" && !ok {
				continue
			}
			target, ok := exitOf(in.Routes, l.Route, guard)
			if !ok {
				continue
			}
			locked := isLocked(in.Routes, l.Route)
			if lockMode && !locked {
				target = other
			}
			lines := []string{withTarget(l.Text, target)}
			if locked && target != "REJECT" {
				if hold, ok := udpHold(l.Text); ok {
					lines = append(lines, hold)
				}
			}
			if l.Mine && dev.Covers(l.Text) {
				mine = append(mine, lines...)
				continue
			}
			rest = append(rest, lines...)
			if devAt >= 0 && heldFor(in.Routes, r.ID) {
				held = append(held, heldLine{l, target, locked && target != "REJECT"})
			}
		}
	}
	if devAt < 0 {
		devAt = len(rest)
	}
	if !lockMode && in.Mode == "rule" { // the app gives devices only while the gateway is in effect
		top, section := deviceRules(in, held, guard)
		mine = append(top, mine...)
		rest = slices.Concat(rest[:devAt], section, rest[devAt:])
	}
	var def routes.Route
	for _, r := range in.Routes {
		if r.ID == routes.Default {
			def = r
		}
	}
	if def.Name == "" {
		return nil, nil, errors.New(i18n.T("模板里没有默认路由", "The template has no default route"))
	}
	match := routes.Group(def)
	if def.Direct {
		match = "DIRECT"
	}
	if lockMode {
		return groups, slices.Concat(mine, ownRules(dev), rest, []string{"MATCH," + other}), nil
	}
	return groups, rulesFor(in.Mode, dev, mine, rest, match), nil
}

// modeTarget is where a mode other than rule sends everything.
func modeTarget(mode string) string {
	if mode == "global" {
		return "GLOBAL"
	}
	return "DIRECT"
}

// ownRules are the developer networks' rules, with their targets.
func ownRules(dev devnet.Overlay) []string {
	var own []string
	for _, r := range dev.Rules {
		own = append(own, withTarget(r.Text, r.Target))
	}
	return own
}

// ipv6Leaks says whether IPv6 the TUN doesn't take gets out around it.
// Android's VPN refuses a family it was given no address or route of
// (VpnService.Builder.allowFamily), and bowel's gives it IPv4 alone.
var ipv6Leaks = runtime.GOOS != "android"

// isLocked says whether route id has the exit lock.
func isLocked(all []routes.Route, id string) bool {
	return slices.ContainsFunc(all, func(r routes.Route) bool { return r.ID == id && r.Locked })
}

// udpHold is the line that goes right after a locked group's rule, so
// that its UDP leaves by the node or not at all. The core passes over a
// rule whose group can't carry UDP, its node having none, and tries the
// next: QUIC or a call would then take another group's rule, or MATCH,
// and go out by another node or by none. This refuses it instead, and
// QUIC falls back to TCP, which the node carries. TCP fails its first
// condition at once. False for a rule it can't be written for.
func udpHold(rule string) (string, bool) {
	sub, ok := logicSafe(rule)
	if !ok {
		return "", false
	}
	return "AND,((NETWORK,UDP),(" + sub + ")),REJECT", true
}

// logicSafe is rule as it can stand inside a logic rule, which the core
// cuts up at its parentheses. A value with a parenthesis in it, as an
// app's name or a keyword can have, is written as the same match by a
// regular expression, with each character but letters and digits by its
// code. Domains, addresses and rule sets never have one.
func logicSafe(rule string) (string, bool) {
	if !strings.ContainsAny(rule, "()") {
		return rule, true
	}
	kind, value, _ := strings.Cut(rule, ",")
	switch kind {
	case "PROCESS-NAME":
		return "PROCESS-NAME-REGEX,^" + quoteRegex(value) + "$", true
	case "PROCESS-PATH-WILDCARD":
		parts := strings.Split(value, "*")
		for i, part := range parts {
			parts[i] = strings.ReplaceAll(quoteRegex(part), `\x3f`, ".")
		}
		return "PROCESS-PATH-REGEX,^" + strings.Join(parts, ".*") + "$", true
	case "DOMAIN-KEYWORD":
		return "DOMAIN-REGEX," + quoteRegex(value), true
	case "DOMAIN":
		return "DOMAIN-REGEX,^" + quoteRegex(value) + "$", true
	}
	return "", false
}

// quoteRegex is s as a regular expression that matches it alone: every
// ASCII character but a letter or a digit by its code, so that none is
// a parenthesis, a comma or anything else the core or the expression
// would read. The core's expressions ignore case, as its names do.
func quoteRegex(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c < 0x80 && !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
			fmt.Fprintf(&b, `\x%02x`, c)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// exitOf is what the core sends route id's traffic to: the route's group,
// or DIRECT or REJECT for a route that has none. A locked route's is
// REJECT where it has no node to go by: while guard says takeover is off,
// and when it goes direct by choice. False if there is no such route.
func exitOf(all []routes.Route, id string, guard bool) (string, bool) {
	for _, r := range all {
		if r.ID != id {
			continue
		}
		switch {
		case r.Locked && (guard || r.Direct):
			return "REJECT", true
		case r.Reject:
			return "REJECT", true
		case r.OwnExit(): // DIRECT, by its own group
		case r.Direct:
			return "DIRECT", true
		}
		return routes.Group(r), true
	}
	return "", false
}

// ExtraPortListener is the name of the listener of an extra port.
func ExtraPortListener(port int) string { return fmt.Sprintf("bowel-port-%d", port) }

// TsnetStateDir is where the core keeps a tsnet node's state, under its
// own folder: the core refuses a path outside it.
const TsnetStateDir = "tailscale"

// tsnetProxy is the core's node of a tailnet.
func tsnetProxy(name string, t devnet.Tsnet) map[string]any {
	dir := TsnetStateDir
	if t.StateDir != "" {
		dir = t.StateDir
	}
	p := map[string]any{"name": name, "type": "tailscale", "state-dir": dir, "udp": true}
	if t.Hostname != "" {
		p["hostname"] = t.Hostname
	}
	if t.AuthKey != "" {
		p["auth-key"] = t.AuthKey
	}
	if t.ControlURL != "" {
		p["control-url"] = t.ControlURL
	}
	return p
}

// rulesFor is the rule list. Outside rule mode the core would ignore the
// list and send everything one way, so the mode becomes the list's last
// line and the routes' rules are left out: the way to this machine's own
// networks stays, and all else goes as the mode says.
func rulesFor(mode string, dev devnet.Overlay, mine, rest []string, def string) []string {
	own := ownRules(dev)
	switch {
	case dev.Empty() || mode == "rule":
		return slices.Concat(mine, own, rest, []string{"MATCH," + def})
	case mode == "global":
		return append(own, "MATCH,GLOBAL")
	}
	return append(own, "MATCH,DIRECT")
}

// dnsPolicy is the user's "pattern=server" entries, and those of dev for
// the patterns the user says nothing about.
func dnsPolicy(user []string, dev []devnet.Policy) map[string][]string {
	policy := map[string][]string{}
	for _, p := range user {
		if k, v, ok := Pair(p); ok {
			policy[k] = append(policy[k], v)
		}
	}
	mine := maps.Clone(policy)
	for _, p := range dev {
		if _, ok := mine[p.Pattern]; !ok {
			policy[p.Pattern] = append(policy[p.Pattern], p.Server)
		}
	}
	return policy
}

// addAbsent adds to policy the patterns of more it has no servers for.
func addAbsent(policy, more map[string][]string) {
	for k, v := range more {
		if _, ok := policy[k]; !ok {
			policy[k] = v
		}
	}
}

// lockedDNS is the nameserver-policy that asks a locked group's names of
// DNS servers by the group, through its node: the user's fallback servers,
// those for names abroad, or else LockedNameservers. Not the core's own
// nameservers, which are for this country's names: asked from abroad they
// answer slowly, fail, or answer for the wrong place (#349). The core
// answers an app's A and AAAA questions itself under fake-ip, but asks
// upstream the others (the HTTPS records browsers want, TXT) and, in other
// modes, all of them: from this machine's address, to servers it can see,
// for names that are to leave by the node alone. Through the group they
// leave by the node, or, with none to go by, not at all.
//
// Only rules that name domains have a pattern: suffixes, whole names,
// GeoSite lists, rule sets of domains. A keyword has none in the policy,
// nor has an app: its questions go as before. A group whose name the core
// would read as a server's options (& or =) gets none either.
func lockedDNS(in Input, o Options) map[string][]string {
	if !in.locks() || in.guarding() {
		return nil
	}
	servers := proxiable(o.Fallback)
	if len(servers) == 0 {
		servers = LockedNameservers
	}
	behavior := map[string]string{}
	for _, s := range in.RuleSets {
		behavior[s.ID] = s.Behavior
	}
	out := map[string][]string{}
	for _, l := range routes.Lines(in.Routes, in.UserRules) {
		i := slices.IndexFunc(in.Routes, func(r routes.Route) bool { return r.ID == l.Route })
		if i < 0 || !in.Routes[i].Locked || in.Routes[i].Direct {
			continue
		}
		group := routes.Group(in.Routes[i])
		key := policyPattern(l, behavior)
		if _, taken := out[key]; key == "" || taken || strings.ContainsAny(group, "&=") {
			continue
		}
		via := make([]string, len(servers))
		for j, s := range servers {
			// The core reads the part after # as the proxy, unescaped.
			via[j] = s + "#" + strings.ReplaceAll(group, "%", "%25")
		}
		out[key] = via
	}
	return out
}

// policyPattern is the nameserver-policy pattern of the names a rule line
// matches, or "" when it matches none the policy can say.
func policyPattern(l routes.Line, behavior map[string]string) string {
	if l.Set != "" {
		// A rule set's file that isn't there is left out of the rules, and
		// the core refuses one of addresses as a policy.
		if b, ok := behavior[l.Set]; !ok || b == "ipcidr" {
			return ""
		}
		return "rule-set:" + routes.RuleSetProvider(l.Set)
	}
	kind, rest, _ := strings.Cut(l.Text, ",")
	value, _, _ := strings.Cut(rest, ",")
	switch kind {
	case "DOMAIN-SUFFIX":
		return "+." + value
	case "DOMAIN":
		return value
	case "GEOSITE":
		return "geosite:" + value
	}
	return ""
}

// proxiable are the servers of list that can be asked through a proxy:
// not the system's, nor DHCP's, nor a tailnet's, nor one the user already
// sends by a proxy of its own.
func proxiable(list []string) []string {
	var out []string
	for _, s := range list {
		scheme, _, found := strings.Cut(strings.ToLower(s), "://")
		if s == "system" || strings.Contains(s, "#") || found && !slices.Contains([]string{"udp", "tcp", "tls", "https", "quic"}, scheme) {
			continue
		}
		out = append(out, s)
	}
	return out
}
