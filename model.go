package main

// The view model. The interface renders from two values: a Snapshot,
// rebuilt whenever anything changes, and a Tick, every second while the
// core runs. Actions are App methods; their results show in the next
// Snapshot.

import (
	"time"

	"github.com/oboo/moho/internal/devtools"
	"github.com/oboo/moho/internal/gateway"
	"github.com/oboo/moho/internal/routes"
	"github.com/oboo/moho/internal/settings"
	"github.com/oboo/moho/internal/sysproxy"
)

// ---- State ----

// State is the one light of the product.
type State string

const (
	StateOK       State = "ok"
	StateDegraded State = "degraded"
	StateError    State = "error"
	StateOff      State = "off"
)

// Snapshot is everything the page shows.
// RuleSetView is what is known of a rule set.
type RuleSetView struct {
	Count     int           `json:"count"`
	Skipped   int           `json:"skipped,omitempty"`
	UpdatedAt time.Time     `json:"updatedAt"`
	Error     string        `json:"error,omitempty"` // of the last update; the last good list stays in use
	Preview   []routes.Rule `json:"preview,omitempty"`
}

type Snapshot struct {
	State State  `json:"state"`
	Issue *Issue `json:"issue,omitempty"`
	Core  Core   `json:"core"`
	// Mode is "rule", "global" or "direct".
	Mode     string   `json:"mode"`
	Takeover Takeover `json:"takeover"`
	// Devices are the other devices that use the gateway.
	Devices   []DeviceView   `json:"devices,omitempty"`
	Routes    []RouteView    `json:"routes"`
	Nodes     []NodeView     `json:"nodes"`
	Exit      *Exit          `json:"exit,omitempty"`
	You       *Located       `json:"you,omitempty"`
	Providers []ProviderView `json:"providers"`
	// Imported is a provider's own routing, when it is used instead of the
	// route groups.
	Imported  *ImportedView `json:"imported,omitempty"`
	RuleCount int           `json:"ruleCount"`
	// RuleSets are the rule sets whose file is there, by service id.
	RuleSets map[string]RuleSetView `json:"ruleSets,omitempty"`
	// Pending lists actions being applied, for loading states:
	// "entry:sys", "entry:tun", "mode", "node:<route>", "test:<route>",
	// "provider:<id>", "providers", "retake", "add".
	Pending []string `json:"pending"`
	Version string   `json:"version"`
	// Settings are the saved options the 设置 page edits.
	Settings   settings.Settings `json:"settings"`
	ConfigPath string            `json:"configPath"`
	// OpenAtLogin: Moho is a login item.
	OpenAtLogin bool `json:"openAtLogin"`
	// ControllerTCP is Moho's own controller address when it fell back to
	// TCP; the dashboards' controller is then that one.
	ControllerTCP string `json:"controllerTcp,omitempty"`
	// CanUndoImport: a configuration was imported, and what it replaced is
	// kept (app_backup.go).
	CanUndoImport bool `json:"canUndoImport,omitempty"`
	// Dev is what the developer networks page shows.
	Dev DevNet `json:"dev"`
	// Tools are the developer tools found.
	Tools []devtools.Tool `json:"tools,omitempty"`
	// Sources are where the package tools download from.
	Sources []devtools.Source `json:"sources,omitempty"`
	// Update is a new version of bowel and how far installing it has got.
	Update *UpdateView `json:"update,omitempty"`
	// UpdateInfo is the rest of what the update's interface shows.
	UpdateInfo UpdateInfo `json:"updateInfo"`
}

// UpdateInfo is about updating, whether or not there is a new version.
type UpdateInfo struct {
	// Can: this copy can update itself.
	Can bool `json:"can"`
	// Checking: the user asked and the answer has not come. Latest: it came
	// and there is nothing newer.
	Checking bool `json:"checking,omitempty"`
	Latest   bool `json:"latest,omitempty"`
	// Just is what the last run's update came to, until it is dismissed.
	Just *JustUpdated `json:"just,omitempty"`
	// From is the version this one was updated from, "" when not known.
	From string `json:"from,omitempty"`
}

// JustUpdated is the update that this launch finished.
type JustUpdated struct {
	From string `json:"from"`
	To   string `json:"to"`
	// OK: this is the version the update asked for.
	OK bool `json:"ok"`
}

// UpdateView is a new version of bowel.
type UpdateView struct {
	// Status: available, downloading, ready (installed, waiting for a
	// restart), restarting or failed.
	Status  string `json:"status"`
	Version string `json:"version"`
	// Notes are the version's section of CHANGELOG.md (Markdown), and Date
	// when it was built: "" and zero when the release has none.
	Notes string    `json:"notes,omitempty"`
	Date  time.Time `json:"date,omitzero"`
	// Percent of the download; at 100 it is being put in place.
	Percent int    `json:"percent,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Issue is the news line: shown only when degraded or broken.
type Issue struct {
	Level string `json:"level"` // warn, error
	Text  string `json:"text"`  // short: it sits in the title bar
	// Detail says more, on hover.
	Detail string `json:"detail,omitempty"`
	// Action is what the button does: "retake", "activity", "providers",
	// "authorize-net" (lets macOS's proxy and DNS be changed: issue 189),
	// "fix:<route id>", "site:<url>" (opens a provider's website), "".
	Action string `json:"action"`
	Label  string `json:"label"`
}

type Core struct {
	State   string `json:"state"` // stopped, starting, running, error
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
}

// Entry is one way traffic enters Moho, as it really is.
type Entry struct {
	// Wanted is the user's choice.
	Wanted bool `json:"wanted"`
	// Status: off, on, hijacked (system proxy points elsewhere), install
	// (TUN needs its one-time authorisation), error (Detail says why).
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Asking is TUN's alone, on Windows: the UAC prompt of a start of its
	// core waits for an answer.
	Asking bool `json:"asking,omitempty"`
}

type Takeover struct {
	// On is whether Moho takes over traffic at all (not paused and an entry wanted).
	On      bool     `json:"on"`
	System  Entry    `json:"system"`
	Tun     Entry    `json:"tun"`
	Port    int      `json:"port"`
	Lan     bool     `json:"lan"`
	LanAddr string   `json:"lanAddr,omitempty"`
	Bypass  []string `json:"bypass"`
	// Written is what the last takeover of the system proxy gave the OS,
	// where the OS takes the bypass list in a form of its own (Windows):
	// the list as written, the entries left out, and what the OS refused.
	Written *sysproxy.Written `json:"written,omitempty"`
	// Gateway is this Mac as the LAN's gateway, as it really is.
	Gateway GatewayView `json:"gateway"`
	// Lock is the exit lock where it holds by the system proxy alone, or
	// does not hold: while takeover is off (status on: the locked groups
	// are refused), while the TUN that takeover goes by is lost (status
	// on with the detail saying so: they go by their nodes), and error
	// with why when nothing brings their traffic to bowel. Nil when no
	// group is locked, or takeover carries it as set.
	Lock *Entry `json:"lock,omitempty"`
}

// GatewayView is gateway mode as measured.
type GatewayView struct {
	Wanted bool `json:"wanted"`
	// Status: off, checking (not looked at yet), on, paused (takeover or
	// TUN is off), install (needs its one-time authorisation), error.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Ready: forwarding can change without asking (authorised before).
	Ready bool `json:"ready"`
	// The network, for the guide and the tips.
	gateway.Network
	// What was measured: forwarding on, the resolver answering on the LAN
	// address, TUN running, the Mac kept awake.
	Forwarding bool `json:"forwarding"`
	DNS        bool `json:"dns"`
	// DNSOther: another server answers DNS on the LAN's port 53, so the
	// devices that use this computer as their DNS get its answers, not the
	// core's, and the per-domain rules don't reach them.
	DNSOther bool `json:"dnsOther,omitempty"`
	Tun      bool `json:"tun"`
	Awake    bool `json:"awake"`
	// Devices is how many other devices have connections through bowel.
	Devices int `json:"devices"`
	// Auto is the step after manual: bowel hands out the LAN's addresses,
	// so every device comes here by itself.
	Auto AutoView `json:"auto"`
}

// AutoView is the gateway handing out addresses (DHCP), as it is.
type AutoView struct {
	// Supported: this system, run like this, can probe for and serve DHCP.
	Supported bool `json:"supported"`
	Wanted    bool `json:"wanted"`
	// Status: off, on, starting (the LAN is being asked whether another
	// server is there, before this one starts), or error (wanted, and not
	// serving: Detail says why).
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Servers are the other DHCP servers the last check found on the LAN;
	// while there is one, bowel must not start its own.
	Servers  []string  `json:"servers"`
	Checked  time.Time `json:"checked,omitzero"`
	Checking bool      `json:"checking,omitempty"`
	// CheckError is why the last check could not be made.
	CheckError string `json:"checkError,omitempty"`
	// Pool is the range new devices get addresses from, and Leases how
	// many hold one now.
	Pool   string `json:"pool,omitempty"`
	Leases int    `json:"leases"`
}

// DeviceView is another device on the LAN that uses the gateway.
type DeviceView struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac,omitempty"`
	Name string `json:"name,omitempty"`
	// Via: "auto" has its address from bowel, "manual" was pointed here on
	// the device itself.
	Via    string `json:"via"`
	Online bool   `json:"online"`
	// Conns are its open connections; Down and Up what the connections
	// bowel still remembers carried.
	Conns  int           `json:"conns"`
	Down   int64         `json:"down"`
	Up     int64         `json:"up"`
	Seen   time.Time     `json:"seen,omitzero"`
	Events []DeviceEvent `json:"events"`
	// Route is the route group all its traffic goes to, a route of its own
	// (app_gateway_devices.go), and RouteName that group's name; "" when it
	// follows the rules as every device does. Bypass: it is left out of the
	// gateway. Away: its route waits for it, its address being another
	// device's now.
	Route     string `json:"route,omitempty"`
	RouteName string `json:"routeName,omitempty"`
	Bypass    bool   `json:"bypass,omitempty"`
	Away      bool   `json:"away,omitempty"`
	// Note is what to know of its route now: what it still waits for.
	Note string `json:"note,omitempty"`
}

// DeviceEvent is a device coming or going, newest first in a list.
type DeviceEvent struct {
	At time.Time `json:"at"`
	// Kind is "on" or "off".
	Kind string `json:"kind"`
	Note string `json:"note,omitempty"`
}

// RouteView is a kind of traffic and where it goes now.
type RouteView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Color   string `json:"color"`
	Summary string `json:"summary"`
	Rules   int    `json:"rules"` // the user's included
	Mine    int    `json:"mine"`  // the user's rules for it
	Direct  bool   `json:"direct"`
	Reject  bool   `json:"reject"` // Direct, and its traffic is refused
	// Auto: the route picks the fastest node and fails over by itself.
	Auto bool `json:"auto"`
	// Policy is its strategy, and Broken why that leaves it no way out now:
	// "scope", "order", "fixed", or "" when it has one.
	Policy routes.Policy `json:"policy"`
	Broken string        `json:"broken,omitempty"`
	// Targets are the sites the route is tested against. The first, Main,
	// decides its nodes' delays and what Auto picks; the others are Sites.
	Main    routes.Target   `json:"main"`
	Targets []routes.Target `json:"targets,omitempty"`
	// Sites are the other targets as timed through Node.
	Sites []SiteDelay `json:"sites,omitempty"`
	// Node is the node in use (a NodeView name), "" for direct routes.
	Node string `json:"node"`
	// Group is the imported group this route is, "" for Moho's own.
	Group string `json:"group,omitempty"`
	// Share is the route's part of today's download, 0–1.
	Share float64 `json:"share"`
	// Locked is the exit lock: a node, or nothing. Refused says its
	// traffic is refused now, takeover being off; Unheld, that the lock
	// does not hold now: neither TUN nor the system proxy brings the
	// group's traffic to bowel, so it may leave directly.
	Locked  bool `json:"locked,omitempty"`
	Refused bool `json:"refused,omitempty"`
	Unheld  bool `json:"unheld,omitempty"`
	// Download is what the scheduled download test chose, for a group that
	// chooses by download speed (routes.Policy.ByDownload).
	Download *DownloadPickView `json:"download,omitempty"`
}

// DownloadPickView is a group's scheduled download test: when it last ran
// and is next due, and the node it chose, "" if none came through or the
// one chosen stopped answering since.
type DownloadPickView struct {
	Node string    `json:"node,omitempty"`
	Mbps float64   `json:"mbps,omitempty"`
	At   time.Time `json:"at,omitzero"` // zero before the first
	Next time.Time `json:"next"`
}

// Place is where something is on the map.
type Place struct {
	Country string  `json:"country"`
	City    string  `json:"city"`
	Flag    string  `json:"flag"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
}

// Located is a place and how it is known: "probe" (measured through the
// node), "name" (guessed from the node's name), "unknown", "locating".
type Located struct {
	Place  *Place `json:"place,omitempty"`
	Source string `json:"source"`
	IP     string `json:"ip,omitempty"`
	// ASN and Org are the network the measured IP belongs to, e.g. 13335
	// and "Cloudflare, Inc."; 0 and "" while that isn't known.
	ASN uint32 `json:"asn,omitempty"`
	Org string `json:"org,omitempty"`
}

type NodeView struct {
	// Name is the node's id in mihomo; Display what people read.
	Name     string `json:"name"`
	Display  string `json:"display"`
	Provider string `json:"provider"` // provider id
	Type     string `json:"type"`
	UDP      bool   `json:"udp"`
	// Delay of the last test of the default route's main target, in ms; 0
	// failed or untested (see Tested). On has them for another route.
	Delay   int     `json:"delay"`
	Tested  bool    `json:"tested"`
	Refused bool    `json:"refused,omitempty"` // the test failed by the site's refusal (NodeTest)
	History []int   `json:"history"`
	Where   Located `json:"where"`
	// Ping is how long the node's server takes to answer this computer, in
	// ms; 0 no answer so far.
	Ping int `json:"ping"`
	// Routes are the node's tests of each route's main target.
	Routes map[string]NodeTest `json:"routes,omitempty"`
	// Download is the node's last download test, asked for by hand; nil
	// when it has had none since bowel started.
	Download *DownloadTest `json:"download,omitempty"`
	// MissingDialer is the proxy or group the node is to reach its server
	// through (its `dialer-proxy`) when the running config has none by that
	// name: the node cannot connect. "" when it dials by itself, or through
	// something that is there.
	MissingDialer string `json:"missingDialer,omitempty"`
	// Composite says it is a composite node: it has no ping of its own.
	Composite bool `json:"composite,omitempty"`
	// Entry is a composite node's entry as it is now, by what people read:
	// the node a new connection goes out through. "" when not known.
	Entry string `json:"entry,omitempty"`
}

// NodeTest is how a node did on a route's main target. Refused: the test
// failed because the site answered and turned the node away, as the sites
// that say so by their status do (routes.Expected), not because nothing
// answered.
type NodeTest struct {
	Delay   int   `json:"delay"`
	Tested  bool  `json:"tested"`
	Refused bool  `json:"refused,omitempty"`
	History []int `json:"history"`
}

// On is the node with the delays it has on a route's main target.
func (n NodeView) On(route string) NodeView {
	if t, ok := n.Routes[route]; ok {
		n.Delay, n.Tested, n.Refused, n.History = t.Delay, t.Tested, t.Refused, t.History
	}
	return n
}

// DownloadTest is how fast a test file came down through a node, past the
// connection's first moments.
type DownloadTest struct {
	Mbps   float64   `json:"mbps"` // 0 with Failed
	Failed bool      `json:"failed,omitempty"`
	At     time.Time `json:"at"`
}

// SiteDelay is how long a site took through a node, in ms; 0 failed, and
// Refused says the site turned the node away (NodeTest).
type SiteDelay struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Delay   int    `json:"delay"`
	Tested  bool   `json:"tested"`
	Refused bool   `json:"refused,omitempty"`
}

// Exit is where the default route's traffic leaves.
type Exit struct {
	Node  string  `json:"node"`
	Where Located `json:"where"`
}

type Usage struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"`
}

type ProviderView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`   // subscription, link, file
	Source     string    `json:"source"` // masked URL or file path
	Enabled    bool      `json:"enabled"`
	AutoUpdate int       `json:"autoUpdate"` // hours, 0 never
	UpdatedAt  time.Time `json:"updatedAt"`
	Usage      *Usage    `json:"usage,omitempty"`
	Error      string    `json:"error,omitempty"`
	Nodes      int       `json:"nodes"`
	// Hidden are the nodes the user removed, by their names in the
	// provider's content; they come back with 恢复.
	Hidden []string `json:"hidden,omitempty"`
	// Warn is what Usage.Warn says: provider.Expired, Spent, Quota, Expire or "".
	Warn string `json:"warn,omitempty"`
	// Routing is about the groups and rules its content brings, if any.
	Routing ProviderRouting `json:"routing"`
	// Chain is what a composite node is made of; nil for any other kind.
	// Its problem, if any, is Error.
	Chain *ChainView `json:"chain,omitempty"`
}

// ChainView is a composite node's two segments.
type ChainView struct {
	Landing     string `json:"landing"`               // the landing node's name
	LandingFrom string `json:"landingFrom,omitempty"` // its provider's id, "" for a link pasted in
	LandingKind string `json:"landingKind,omitempty"` // ss, hysteria2, …
	EntryFrom   string `json:"entryFrom"`             // the entry's provider's id
	EntryName   string `json:"entryName"`             // and its name
	Entry       string `json:"entry,omitempty"`       // the entry node's name; "" the fastest
}

// ProviderRouting is the routing a provider's content brings with it.
type ProviderRouting struct {
	Groups int  `json:"groups,omitempty"`
	Rules  int  `json:"rules,omitempty"`
	InUse  bool `json:"inUse,omitempty"` // it is what routes traffic now
	// Remote is how many subscriptions of its own (proxy-providers) the
	// config's groups take nodes from: the core downloads those, and only
	// while the routing is in use.
	Remote int `json:"remote,omitempty"`
	// Problem is why it can't be used, "" when it can.
	Problem string `json:"problem,omitempty"`
	// NeedsFile is the proxy-provider of its config that is a local file
	// bowel has no local file Provider for; adding one by that name is all
	// the problem takes.
	NeedsFile string `json:"needsFile,omitempty"`
}

// ImportedView is a provider's own routing, as it is now.
type ImportedView struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Rules    int    `json:"rules"`
	// Paused are the user's rules and rule sets that wait for bowel's
	// routing to come back.
	PausedRules int         `json:"pausedRules"`
	PausedSets  int         `json:"pausedSets"`
	Groups      []GroupView `json:"groups"`
	// Unused are the config's settings that act on traffic and are not
	// used, as the config names them (core.Imported.Unused).
	Unused []string `json:"unused,omitempty"`
	// DNSFill are the config's DNS lists (nameserver, hosts and the like,
	// as the config names them) that the settings have differently: they
	// can be copied into the settings, once, when asked. DNSSkipped are the
	// entries of them that would be left out.
	DNSFill    []string `json:"dnsFill,omitempty"`
	DNSSkipped []string `json:"dnsSkipped,omitempty"`
}

// GroupView is one group of an imported config.
type GroupView struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // the core's word: select, url-test, …
	// Route is the route this group is, "" if only other groups use it.
	Route string `json:"route,omitempty"`
	Rules int    `json:"rules"` // how many rules send traffic here
	Now   string `json:"now,omitempty"`
	// Exit is the node at the end of the chain (a NodeView name), "" for none.
	Exit string `json:"exit,omitempty"`
	// Selectable: the user chooses its member. In the other kinds the core does.
	Selectable bool         `json:"selectable"`
	Members    []MemberView `json:"members"`
}

// MemberView is what a group can point at: a node, a group or a built-in.
type MemberView struct {
	Name   string `json:"name"` // the core's
	Node   string `json:"node,omitempty"`
	Group  bool   `json:"group,omitempty"`
	Delay  int    `json:"delay"`
	Tested bool   `json:"tested"`
}

// ---- Tick ----

type Tick struct {
	Down int64 `json:"down"` // bytes per second
	Up   int64 `json:"up"`
	// ByRoute is the download rate of each route id.
	ByRoute   map[string]int64 `json:"byRoute"`
	Apps      []AppRate        `json:"apps"`
	Events    []Event          `json:"events"` // newest first
	Active    int              `json:"active"`
	TodayDown int64            `json:"todayDown"`
	TodayUp   int64            `json:"todayUp"`
	MonthDown int64            `json:"monthDown"`
	// AppsUnknown: the core can't tell which program on this computer
	// opened a connection (monitor.Snapshot.Unnamed), so no rule for an
	// application matches. On macOS it takes how the core is signed: one
	// signed by an Apple Development identity, as `mygo dev` signed it
	// until MyGo 0.9.1, saw none in any combination tried on 27.2 (#131);
	// the linker's signature mygo dev now leaves on it does see them.
	AppsUnknown bool `json:"appsUnknown,omitempty"`
}

type AppRate struct {
	App   string `json:"app"`
	Host  string `json:"host"` // its busiest destination
	Route string `json:"route"`
	Down  int64  `json:"down"`
	Up    int64  `json:"up"`
	Conns int    `json:"conns"`
}

type Event struct {
	Time   time.Time `json:"time"`
	Text   string    `json:"text"` // "Arc → youtube.com"
	Route  string    `json:"route"`
	Node   string    `json:"node"` // display name, "" for direct
	Failed bool      `json:"failed"`
}

// ---- Activity ----

type Conn struct {
	ID      string `json:"id"`
	App     string `json:"app"`
	Process string `json:"process"` // executable path
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Network string `json:"network"` // tcp, udp
	Rule    string `json:"rule"`
	Payload string `json:"payload"`
	Route   string `json:"route"` // route id, "" when unknown
	// Node is the display name of the node, "" for direct.
	Node     string    `json:"node"`
	Chain    []string  `json:"chain"` // display names, outermost first
	Down     int64     `json:"down"`
	Up       int64     `json:"up"`
	DownRate int64     `json:"downRate"`
	UpRate   int64     `json:"upRate"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end,omitzero"`
	Status   string    `json:"status"` // active, closed, failed, blocked
	Error    string    `json:"error,omitempty"`
}

type LogLine struct {
	Seq   int64     `json:"seq"`
	Time  time.Time `json:"time"`
	Level string    `json:"level"` // debug, info, warning, error
	Text  string    `json:"text"`
}
