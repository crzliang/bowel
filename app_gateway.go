package main

// Gateway mode: this Mac as the LAN's gateway. The core's side (TUN, the
// resolver on port 53) is in the config; the system's (IP forwarding,
// staying awake) is internal/gateway's. What the interface shows is
// measured, every few seconds while it is wanted.

import (
	"context"
	"log"
	"net"
	"time"

	"github.com/oboo/moho/internal/gateway"
	"github.com/oboo/moho/internal/i18n"
	"github.com/oboo/moho/internal/settings"
	"github.com/oboo/moho/internal/tun"
)

// osGateway is the system the gateway changes. Tests replace it, so that
// they never touch the Mac's forwarding or its sleep.
var osGateway = gateway.OS

// osTun installs TUN's core, as the gateway needs it. Tests replace it.
var osTun = struct {
	installed func(path string) bool
	step      func(src, dst string) (tun.Step, error)
	admin     func(prompt string, steps ...tun.Step) error
	install   func(src, dst string) error
	needsRule func(dst string) bool                           // Linux: the polkit rule for the core's resolvectl is missing or another device's
	linkDNS   func(ctx context.Context) (pointed, known bool) // Linux: whether systemd-resolved has DNS servers for the TUN device
	firewall  func() bool                                     // Linux: ufw or firewalld may drop what comes back on the TUN device
}{tun.Installed, tun.InstallStep, tun.Admin, tun.Install, tun.NeedsRule, tun.LinkDNS, gateway.TunFirewall}

// gwProbe is what the last look at the gateway found.
type gwProbe struct {
	at      time.Time // zero: not looked yet
	net     gateway.Network
	fwd     bool // IPv4 forwarding is on
	dns     bool // the resolver answers on the LAN address's port 53
	dnsOurs bool // and it is this core answering, not another server that had the port first
	devices int  // other devices with connections through the core
}

// gatewayPrompt is what the administrator dialog says when it is shown
// for the gateway, with or without TUN's installation.
func gatewayPrompt() string {
	return i18n.T("bowel 需要授权以启用网关模式（只需一次）", "bowel needs authorization to turn on gateway mode (only once)")
}

// gatewayOn is whether the gateway should be in effect: wanted, and TUN
// in effect (takeover on, TUN wanted and installed).
func (a *App) gatewayOn(s settings.Settings) bool {
	return s.Gateway && a.takeoverOn(s) && s.Tun && osTun.installed(a.tunBin) && a.tunFault.Load() == nil
}

// What was found on the LAN address's port 53 when the gateway was turned
// on: unknown until the first config is built with it on.
const (
	dns53Unknown int32 = iota
	dns53Free          // nobody answered: the core takes port 53 itself
	dns53Taken         // another server answered: the core leaves it alone
)

// gatewayDNS53 says whether the gateway's resolver has to keep off the LAN's
// port 53: something else answered there when the gateway was turned on, as
// a router's dnsmasq or systemd-resolved's stub does. Binding it would fail
// anyway, and the resolver is still there for TUN's hijack on this machine's
// own port.
//
// Asked once per run with the gateway on, and kept: once the core holds port
// 53 the question finds the core itself, and configs would be built for one
// port and the other in turn.
func (a *App) gatewayDNS53() bool {
	switch a.dns53.Load() {
	case dns53Taken:
		return true
	case dns53Free:
		return false
	}
	sys := a.gw.System()
	n := sys.Network()
	if n.IP == "" {
		return false // no LAN, so no port to give up
	}
	if !a.dns53Ours.Load() && sys.AnswersDNS(net.JoinHostPort(n.IP, "53")) {
		a.dns53.Store(dns53Taken)
		return true
	}
	a.dns53.Store(dns53Free)
	return false
}

// setGateway turns gateway mode on or off. On needs TUN, so it turns TUN
// and takeover on too; the first time it asks for an administrator's
// authorisation, once for TUN and the gateway together. From a paused
// takeover the system proxy stays out of it: a server that is only a
// gateway has no desktop to set one on, and would show an error for it.
func (a *App) setGateway(on bool) error {
	done := a.begin("gateway")
	defer done()
	if !on {
		// The next time asks port 53 afresh: what answers there may have
		// changed since, a router's DNS turned on say.
		a.dns53.Store(dns53Unknown)
		a.dns53Ours.Store(false)
	}
	if on {
		if err := a.prepareGateway(); err != nil {
			return err
		}
	}
	if _, err := a.settings.Update(func(s *settings.Settings) { wantGateway(s, on) }); err != nil {
		return err
	}
	err := a.afterTakeover()
	a.syncGateway() // also when the core failed to take the new config
	a.probeGateway()
	a.emit()
	if err != nil {
		return err
	}
	return a.gatewayErr()
}

// wantGateway is the switch in the settings. On turns TUN and the takeover
// on with it; off leaves both as they are.
func wantGateway(s *settings.Settings, on bool) {
	s.Gateway = on
	if !on {
		s.GatewayAuto, s.GatewayAutoLAN = false, "" // the next time starts at manual again
		return
	}
	if s.Paused { // nothing was taken over: only TUN goes on, as with TUN's own switch
		s.SystemProxy = false
	}
	s.Tun, s.Paused = true, false
}

// prepareGateway gets what the gateway needs root for: TUN's core, and
// the right to change forwarding. Both under one authorisation; nothing
// is asked when both are there.
func (a *App) prepareGateway() error {
	if err := tun.DeviceReady(); err != nil {
		return err
	}
	sys := a.gw.System()
	needTun := a.tunNeedsInstall()
	if !needTun && sys.Ready() {
		return nil
	}
	var pre []tun.Step
	if needTun {
		st, err := osTun.step(a.coreBin, a.tunBin)
		if err != nil {
			return err
		}
		pre = append(pre, st)
	}
	var err error
	if sys.Ready() {
		err = osTun.admin(tun.Prompt(), pre...)
	} else {
		err = sys.Prepare(gatewayPrompt(), pre...)
	}
	if needTun {
		a.noteTunInstall(err)
	}
	if err != nil {
		return err
	}
	if needTun {
		a.tunInstalled()
	}
	return nil
}

// syncGateway makes forwarding follow the settings: on while the gateway
// is in effect, back as it was otherwise (also after a crash left it on).
func (a *App) syncGateway() {
	var err error
	if a.gatewayOn(a.settings.Get()) {
		err = a.gw.Enable()
	} else {
		err = a.gw.Disable()
	}
	a.mu.Lock()
	a.gwErr = err
	a.mu.Unlock()
	if err != nil {
		log.Println("gateway:", err)
	}
	a.syncDHCP()
}

func (a *App) gatewayErr() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gwErr
}

// probeGateway looks at the gateway as it really is, while it is wanted.
func (a *App) probeGateway() {
	s := a.settings.Get()
	if !s.Gateway {
		a.mu.Lock()
		a.gwProbe = gwProbe{}
		a.mu.Unlock()
		return
	}
	sys := a.gw.System()
	pr := gwProbe{at: time.Now(), net: sys.Network()}
	pr.fwd, _ = sys.Forwarding()
	if pr.net.IP != "" {
		pr.dns = sys.AnswersDNS(net.JoinHostPort(pr.net.IP, "53"))
		// A server that had the port first answers too, and its answers
		// aren't bowel's: the LAN's devices then go by address, not by the
		// routes' names.
		pr.dnsOurs = pr.dns && a.dns53.Load() != dns53Taken
	}
	pr.devices = gateway.Devices(a.mon.Sources(), gateway.LocalAddrs())
	a.updateDevices()
	a.tendAuto()
	a.mu.Lock()
	a.gwProbe = pr
	a.mu.Unlock()
}

// probeSoon looks again in the background, at most every 4 seconds and
// one look at a time.
func (a *App) probeSoon() {
	a.mu.Lock()
	due := a.settings.Get().Gateway && !a.gwProbing && time.Since(a.gwProbe.at) >= 4*time.Second
	if due {
		a.gwProbing = true
	}
	a.mu.Unlock()
	if !due {
		return
	}
	go func() {
		a.probeGateway()
		a.mu.Lock()
		a.gwProbing = false
		a.mu.Unlock()
		a.emit()
	}()
}

// gatewayView is the gateway as the interface shows it: on only when
// everything it needs is measured to work.
func gatewayView(s settings.Settings, on bool, tunStatus string, ready, awake bool, pr gwProbe, err error) GatewayView {
	g := GatewayView{Wanted: s.Gateway, Status: "off", Ready: ready, Network: pr.net,
		Forwarding: pr.fwd, DNS: pr.dns, DNSOther: pr.dns && !pr.dnsOurs, Tun: tunStatus == "on", Awake: awake, Devices: pr.devices}
	if !s.Gateway {
		return g
	}
	switch {
	case !on || !s.Tun:
		g.Status, g.Detail = "paused", i18n.T("接管暂停了，网关也暂停", "Takeover is paused, so the gateway is too")
	case tunStatus == "install" || (!ready && !pr.fwd):
		g.Status, g.Detail = "install", i18n.T("需要授权一次", "Needs authorization once")
	case tunStatus != "on":
		g.Status, g.Detail = "error", i18n.T("TUN 没有运行", "TUN isn't running")
	case pr.at.IsZero():
		g.Status = "checking"
	case pr.net.IP == "":
		g.Status, g.Detail = "error", i18n.T("这台 Mac 没有连上局域网", "This Mac isn't on a LAN")
	case !pr.fwd:
		g.Status, g.Detail = "error", i18n.T("IP 转发没有打开", "IP forwarding is off")
		if err != nil {
			g.Detail = err.Error()
		}
	case !pr.dns:
		g.Status, g.Detail = "error", i18n.T("53 端口没有应答 DNS", "Nothing answers DNS on port 53")
	default:
		g.Status = "on"
	}
	return g
}
