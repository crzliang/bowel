package core

import (
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/oboo/moho/internal/routes"
)

// dnsOf builds the config of in and returns its dns section.
func dnsOf(t *testing.T, in Input) map[string]any {
	t.Helper()
	out, err := BuildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	dns, _ := cfg["dns"].(map[string]any)
	return dns
}

// With the gateway on, the resolver answers the LAN on port 53, with fake
// IPs unless redir-host is the mode chosen; without it, only TUN's own port.
func TestBuildConfigGateway(t *testing.T) {
	in := Input{Routes: routes.Template(), Mode: "rule", MixedPort: 7899, ProbePort: 7900, TestURL: "x", Tun: true}
	in.Options = DefaultOptions.Clone()
	in.DNSMode = "redir-host"

	dns := dnsOf(t, in)
	if dns["listen"] != "127.0.0.1:1053" || dns["enhanced-mode"] != "redir-host" {
		t.Fatalf("TUN alone: listen %v, mode %v", dns["listen"], dns["enhanced-mode"])
	}

	// redir-host is a choice, and the gateway keeps it.
	in.Gateway = true
	dns = dnsOf(t, in)
	if dns["enable"] != true || dns["listen"] != "0.0.0.0:53" || dns["enhanced-mode"] != "redir-host" || dns["fake-ip-range"] != nil {
		t.Fatalf("gateway on redir-host: %v", dns)
	}

	// fake-ip is the gateway's own default, and any other mode becomes it.
	in.DNSMode = "fake-ip"
	if dns := dnsOf(t, in); dns["enhanced-mode"] != "fake-ip" || dns["fake-ip-range"] == nil {
		t.Fatalf("gateway on fake-ip: %v", dns)
	}
	in.DNSMode = ""
	if dns := dnsOf(t, in); dns["enhanced-mode"] != "fake-ip" {
		t.Fatalf("gateway with no mode chosen: %v", dns)
	}
	in.DNSMode = "redir-host"

	// The gateway needs TUN: without it, nothing listens on the LAN.
	// Port 53 is another server's (a router's dnsmasq, say): the resolver
	// keeps to this machine's own port, where TUN's hijack reaches it.
	in.Tun, in.Port53Taken = true, true
	if dns := dnsOf(t, in); dns["enable"] != true || dns["listen"] != "127.0.0.1:1053" || dns["enhanced-mode"] != "redir-host" {
		t.Fatalf("gateway with port 53 taken: %v", dns)
	}
	in.Port53Taken = false

	in.Tun = false
	if dns := dnsOf(t, in); dns != nil && dns["listen"] != nil {
		t.Fatalf("gateway without TUN: %v", dns)
	}
	in.DNS = true
	if dns := dnsOf(t, in); dns["listen"] != nil || dns["enhanced-mode"] != "redir-host" {
		t.Fatalf("gateway without TUN, DNS on: %v", dns)
	}
}
