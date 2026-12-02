// Command jitd is a proof-of-concept just-in-time access service for Tailscale
// Services. It runs as its own tailnet node (tsnet), identifies callers with
// WhoIs, and grants approved access by setting a custom device posture
// attribute with an expiry through the Tailscale API.
//
// Logs go to stderr.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"tailscale.com/tsnet"

	"github.com/atoonk/tailscale-jit/jitd/internal/google"
	"github.com/atoonk/tailscale-jit/jitd/internal/googlesetup"
	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/jithttp"
	"github.com/atoonk/tailscale-jit/jitd/internal/jitmcp"
	"github.com/atoonk/tailscale-jit/jitd/internal/okta"
	"github.com/atoonk/tailscale-jit/jitd/internal/oktasetup"
	"github.com/atoonk/tailscale-jit/jitd/internal/setup"
	"github.com/atoonk/tailscale-jit/jitd/internal/slackbot"
	"github.com/atoonk/tailscale-jit/jitd/internal/tsapi"
)

// version is what MCP clients see as serverInfo.version. The release
// workflow stamps it from the tag (-X main.version=...).
var version = "dev"

func main() {
	hostname := flag.String("hostname", "jit", "tailnet hostname for this node")
	stateDir := flag.String("state-dir", "tsnet-state", "directory for the tsnet node state (keep it; otherwise the node re-registers)")
	dataPath := flag.String("data", "jit.db", "SQLite database for approval flows and access requests. Upgrading from an older jitd: name its .json data file, and jitd uses the .db of the same name, filled from the .json the first time (a new jit.db also picks up jit-data.json next to it). The .json is left alone")
	apiBase := flag.String("ts-api", tsapi.DefaultBaseURL, "Tailscale API base URL")
	envFile := flag.String("env-file", defaultEnvFile(), "file with the Tailscale API credentials (TS_OAUTH_CLIENT_ID with TS_OAUTH_CLIENT_SECRET or TS_ID_TOKEN, or TS_API_KEY), one KEY=VALUE per line; the environment is used for anything the file lacks. SLACK_BOT_TOKEN and SLACK_APP_TOKEN here set up Slack instead of the Slack page")
	jitTag := flag.String("tag", "tag:jit", "tag this node runs as (used in the policy snippet)")
	expiryInterval := flag.Duration("expiry-interval", 30*time.Second, "how often to mark approved requests past their expiry as expired")
	policySnippet := flag.Bool("policy-snippet", false, "print the policy-file snippet for the current approval flows and exit")
	admins := flag.String("admins", "", "comma-separated principals who may manage approval flows and see every request (logins, group:, okta:, tag:); nobody if empty")
	https := flag.Bool("https", false, "serve HTTPS on :443 with a Tailscale certificate (needs HTTPS enabled for the tailnet); :80 then redirects")
	service := flag.String("service", "", "also serve :80 as this Tailscale Service (for example svc:jit), so any running jitd node tagged -tag can host it behind one stable address. The Service and its host approval are set up in the policy; the node's own :80 keeps working")
	extraHosts := flag.String("hosts", "", "comma-separated extra names jitd answers to (Host header), for example a DNS name that points at the Service")
	verbose := flag.Bool("verbose", false, "log tsnet backend and every HTTP request")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: jitd [flags]\n\njitd grants just-in-time access on a tailnet. "+
			"Install guide and docs: https://github.com/atoonk/tailscale-jit/tree/main/jitd\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if name := strings.TrimPrefix(*service, "svc:"); *service != "" && strings.EqualFold(*hostname, name) {
		// The Service's MagicDNS name is the same as a node's, so a node called that would clash with it.
		fmt.Fprintf(os.Stderr, "jitd: -hostname=%s is the name of -service=%s; give the node another hostname\n", *hostname, *service)
		os.Exit(2)
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if *policySnippet {
		store, err := jit.OpenReadOnly(*dataPath)
		if err != nil {
			log.Error("cannot read the database", "err", err)
			os.Exit(1)
		}
		defer store.Close()
		fmt.Print((&jit.Service{Store: store}).PolicySnippet(*jitTag))
		return
	}

	store, err := jit.Open(*dataPath)
	if err != nil {
		log.Error("cannot use the database", "err", err)
		os.Exit(1)
	}
	defer store.Close()
	switch {
	case store.Imported != "":
		log.Info("imported the old JSON data file into the database; the JSON file is no longer read, keep it as a backup",
			"from", store.Imported, "into", store.Path)
	case store.Ignored != "":
		log.Info("using the database; the JSON file it was imported from is no longer read", "database", store.Path, "json", store.Ignored)
	}
	if store.Mode&0o077 != 0 {
		log.Warn("other users can read the database; run: chmod 600 "+store.Path, "mode", store.Mode)
	}
	svc := &jit.Service{Store: store, Log: log, UIPorts: []string{"tcp:80"}}
	if *https {
		svc.UIPorts = []string{"tcp:80", "tcp:443"} // :80 redirects to :443
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The API client is filled in by the setup check, and replaced whenever
	// an admin re-runs it, so fixing the credentials needs no restart.
	ts := &tsapi.Switchable{}
	svc.TS = ts
	// Okta, for flows that grant Okta group membership and for okta:
	// principals: OKTA_ORG_URL and either OKTA_API_TOKEN or a service app
	// (OKTA_CLIENT_ID, OKTA_PRIVATE_KEY, ...), plus the optional
	// OKTA_GRANT_ALLOWLIST and OKTA_READ_ALLOWLIST, from the env file
	// (re-read on use, so editing it needs no restart) or the environment.
	// Without credentials there, the ones an admin saved on the Okta page
	// (in the database) are used; the allowlists only ever come from the
	// env file or the environment.
	//
	// A credential set in the env file wins over the environment when it
	// is not empty. An allowlist counts as set as soon as its name is
	// there, in the file first: "OKTA_GRANT_ALLOWLIST=" allows no group,
	// and only a list that is absent everywhere allows all of them.
	//
	// The env file need not exist. One that was read and is gone later
	// counts as unreadable, for Okta and Google alike.
	optEnv := &setup.OptionalEnvFile{Path: *envFile}
	if *envFile != "" {
		if _, err := os.Stat(*envFile); errors.Is(err, os.ErrNotExist) {
			log.Info("there is no env file; settings come from the pages and the environment", "env_file", *envFile)
		}
	}
	oktaLists := []string{jit.EnvOktaGrantAllowlist, jit.EnvOktaReadAllowlist}
	oktaVars := func() (map[string]string, error) {
		vars := map[string]string{}
		for _, k := range okta.CredentialVars {
			vars[k] = os.Getenv(k)
		}
		for _, k := range oktaLists {
			if v, set := os.LookupEnv(k); set {
				vars[k] = v
			}
		}
		if *envFile == "" {
			return vars, nil
		}
		fromFile, err := optEnv.Read()
		if err != nil {
			return nil, err
		}
		for _, k := range okta.CredentialVars {
			if v := fromFile[k]; v != "" {
				vars[k] = v
			}
		}
		for _, k := range oktaLists {
			if v, set := fromFile[k]; set {
				vars[k] = v
			}
		}
		return vars, nil
	}
	oktaSetup := &oktasetup.Manager{Store: store, Svc: svc, Env: oktaVars, EnvFile: *envFile, Log: log}
	if err := oktaSetup.Load(); err != nil {
		log.Error("cannot read the Okta credentials saved on the Okta page from the database", "err", err)
	}
	// While the env file cannot be read (a bad line, a permission, a file
	// that was there and is gone), Okta carries on with the settings read
	// last, so that an edit gone wrong neither switches off the removal of
	// memberships nor opens the allowlists. If it was there and never
	// readable, Okta is off and no group is allowed. A file that has not
	// been there since jitd started sets nothing.
	oktaClient := &okta.Dynamic{Load: oktaSetup.Vars, OnLoadError: func(err error) {
		if err != nil {
			log.Error("cannot read the Okta settings; carrying on with the ones read last, if any", "env_file", *envFile, "err", err)
		} else {
			log.Info("the Okta settings are readable again", "env_file", *envFile)
		}
	}}
	svc.Okta = oktaClient
	svc.OktaLimits = func() jit.OktaAllowlist {
		vars, err := oktaClient.Vars()
		if err != nil {
			return jit.NoOktaGroups()
		}
		return jit.ParseOktaAllowlist(vars)
	}
	if vars, err := oktaClient.Vars(); err == nil && okta.Configured(vars) {
		if _, err := okta.NewFromValues(vars); err != nil {
			log.Error("okta credentials are set but unusable; Okta stays off until they are fixed", "err", err)
		}
	}
	if svc.OktaEnabled() {
		lim := svc.OktaLimits()
		auth := "api token"
		if vars, _ := oktaClient.Vars(); vars["OKTA_CLIENT_ID"] != "" {
			auth = "service app " + vars["OKTA_CLIENT_ID"]
		}
		from := "the environment or the env file"
		if oktaSetup.Status().Source == oktasetup.SourceUI {
			from = "the Okta page (jitd's database)"
		}
		log.Info("okta enabled", "auth", auth, "credentials_from", from, "grant_allowlist", lim.Grant, "read_allowlist", lim.Read)
		if len(lim.Grant) == 0 || len(lim.Read) == 0 {
			log.Warn("an Okta allowlist is set but empty: jitd may use no Okta group for that purpose", "grant_allowlist", lim.Grant, "read_allowlist", lim.Read)
		}
		if jit.AllowsAll(lim.Grant) || jit.AllowsAll(lim.Read) {
			log.Info("an Okta allowlist is \"*\": jitd may use any Okta group its credential can reach for that purpose (" +
				jit.EnvOktaGrantAllowlist + ", " + jit.EnvOktaReadAllowlist + ")")
		}
	}
	// Google, for flows that grant Google group membership. Its settings
	// are made on the Google page and kept in the database: the service
	// account's key, the domains whose users may be added, and the groups
	// flows may grant. Each of GOOGLE_SERVICE_ACCOUNT_JSON (the key file on
	// one line), GOOGLE_ALLOWED_DOMAINS and GOOGLE_GRANT_ALLOWLIST in the
	// env file or the environment wins over the page, for whoever runs
	// jitd from a Secret. The key counts when it is not empty, a list as
	// soon as its name is there; the file wins over the environment.
	googleLists := []string{google.EnvDomains, google.EnvGrantAllowlist}
	googleVars := func() (map[string]string, error) {
		vars := map[string]string{}
		if v := os.Getenv(google.EnvKey); strings.TrimSpace(v) != "" {
			vars[google.EnvKey] = v
		}
		for _, k := range googleLists {
			if v, set := os.LookupEnv(k); set {
				vars[k] = v
			}
		}
		if *envFile == "" {
			return vars, nil
		}
		fromFile, err := optEnv.Read()
		if err != nil {
			return nil, err
		}
		if v := fromFile[google.EnvKey]; v != "" {
			vars[google.EnvKey] = v
		}
		for _, k := range googleLists {
			if v, set := fromFile[k]; set {
				vars[k] = v
			}
		}
		return vars, nil
	}
	googleSetup := &googlesetup.Manager{Store: store, Svc: svc, Env: googleVars, EnvFile: *envFile, Log: log}
	if err := googleSetup.Load(); err != nil {
		log.Error("cannot read the Google settings saved on the Google page from the database", "err", err)
	}
	// As with Okta: while the env file cannot be read, Google carries on
	// with the settings read last, and if it was there and never readable
	// Google is off and no group is allowed.
	googleClient := &google.Dynamic{Load: googleSetup.Vars, OnLoadError: func(err error) {
		if err != nil {
			log.Error("cannot read the Google settings; carrying on with the ones read last, if any", "env_file", *envFile, "err", err)
		} else {
			log.Info("the Google settings are readable again", "env_file", *envFile)
		}
	}}
	svc.Google = googleClient
	svc.GoogleLimits = func() jit.GoogleLimits {
		vars, err := googleClient.Vars()
		if err != nil {
			return jit.NoGoogleGroups()
		}
		return jit.ParseGoogleLimits(vars)
	}
	if vars, err := googleClient.Vars(); err == nil && google.Configured(vars) {
		if _, err := google.NewFromValues(vars); err != nil {
			log.Error("the Google service account key is set but unusable; Google stays off until it is fixed", "err", err)
		}
	}
	if svc.GoogleEnabled() {
		lim := svc.GoogleLimits()
		st := googleSetup.Status()
		from := "the environment or the env file"
		if st.Source == googlesetup.SourceUI {
			from = "the Google page (jitd's database)"
		}
		log.Info("google enabled", "service_account", st.Account, "key_from", from, "allowed_domains", lim.Domains, "grant_allowlist", lim.Grant)
		if len(lim.Domains) == 0 {
			log.Warn("no allowed domains are set for Google: jitd adds nobody to a Google group until an admin names them on the Google page")
		}
	}
	svc.PolicyCache = &jit.PolicyCache{TS: ts, TTL: time.Minute, Log: log}
	for _, a := range strings.Split(*admins, ",") {
		if a = strings.TrimSpace(a); a != "" {
			if err := jit.ValidatePrincipal(jit.Principal(a)); err != nil {
				log.Error("-admins", "err", err)
				os.Exit(1)
			}
			svc.Admins = append(svc.Admins, jit.Principal(a))
		}
	}
	// No form checks -admins, so a typo in an okta: group would otherwise
	// only show as somebody not being an admin.
	for _, a := range svc.Admins {
		if !a.IsOkta() {
			continue
		}
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := svc.CheckOktaPrincipal(cctx, a); err != nil {
			log.Error("-admins names an Okta group jitd cannot use right now; it makes nobody an admin until it can", "principal", string(a), "err", err)
		}
		cancel()
	}
	if len(svc.Admins) == 0 {
		log.Warn("no -admins configured: nobody can manage approval flows or see other people's requests")
	} else if !slices.ContainsFunc(svc.Admins, jit.Principal.IsLogin) {
		// group: and tag: admins are resolved through the Tailscale API: if
		// the credential is missing or broken, nobody can reach the Setup
		// page to fix it.
		log.Warn("-admins lists no login: if the Tailscale API credential is missing or broken, group admins cannot be resolved and nobody can open the Tailscale page (/admin/integrations/tailscale) to fix it; add at least one login")
	}

	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		log.Error("creating state dir", "err", err)
		os.Exit(1)
	}
	srv := &tsnet.Server{
		Hostname: *hostname,
		Dir:      *stateDir,
		UserLogf: func(format string, args ...any) {
			log.Info("tsnet: " + strings.TrimSpace(fmt.Sprintf(format, args...)))
		},
	}
	if *verbose {
		srv.Logf = func(format string, args ...any) {
			log.Debug("tsnet backend: " + strings.TrimSpace(fmt.Sprintf(format, args...)))
		}
	}
	defer srv.Close()

	// With a federated identity, the node joins (or logs in again) with a
	// single-use auth key jitd creates and deletes once the node is up. If
	// that fails, a node that has joined before carries on without one.
	var deleteNodeKey func(context.Context) error
	if vars, err := nodeKeyVars(*envFile); err != nil {
		log.Warn("cannot read the Tailscale credentials for the node's auth key", "err", err)
	} else {
		deleteNodeKey, err = federatedNodeKey(ctx, srv, *jitTag, vars, func(vars map[string]string) (authKeys, error) {
			return tsapi.NewFromValues(ctx, *apiBase, vars)
		})
		if err != nil {
			log.Warn("cannot create an auth key for the node through the federated identity; a node that has not joined yet will wait for a login", "err", err)
		}
	}
	log.Info("starting tsnet node", "hostname", *hostname, "state_dir", *stateDir, "auth_key_set", os.Getenv("TS_AUTHKEY") != "", "federated_auth_key", deleteNodeKey != nil)
	st, err := srv.Up(ctx)
	if deleteNodeKey != nil {
		if err := deleteNodeKey(context.WithoutCancel(ctx)); err != nil {
			log.Warn("cannot delete the node's auth key; it expires by itself", "ttl", nodeKeyTTL, "err", err)
		}
	}
	if err != nil {
		log.Error("tsnet up", "err", err)
		os.Exit(1)
	}
	var ips []string
	for _, ip := range st.TailscaleIPs {
		ips = append(ips, ip.String())
	}
	dns := ""
	if st.Self != nil {
		dns = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	log.Info("tsnet node up", "dns_name", dns, "ips", ips)

	lc, err := srv.LocalClient()
	if err != nil {
		log.Error("tsnet local client", "err", err)
		os.Exit(1)
	}
	checker := &setup.Checker{
		EnvFile: *envFile,
		Store:   store,
		APIBase: *apiBase,
		Tag:     *jitTag,
		Target:  ts,
		Log:     log,
		Node: func(ctx context.Context) (setup.Node, error) {
			st, err := lc.StatusWithoutPeers(ctx)
			if err != nil {
				return setup.Node{}, err
			}
			if st.Self == nil {
				return setup.Node{}, errors.New("no self node in status")
			}
			n := setup.Node{ID: string(st.Self.ID), DNSName: strings.TrimSuffix(st.Self.DNSName, ".")}
			if st.Self.Tags != nil {
				n.Tags = st.Self.Tags.AsSlice()
			}
			return n, nil
		},
	}
	// Check at startup, and keep retrying while the failure is transient
	// (e.g. the network is not up yet): the result decides whether approvals
	// can work, and nobody may be around to click "Check again".
	go func() {
		wait := 10 * time.Second
		for checker.Run(ctx).Transient {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = min(2*wait, 5*time.Minute)
		}
	}()

	// With a Service, links use its name: that is the address people are granted.
	// shortcut: plain HTTP on :80 only (matches the non-https listener); add TLS if -https is ever used with a Service.
	var svcLn net.Listener
	svcFQDN := ""
	if *service != "" {
		sl, err := srv.ListenService(*service, tsnet.ServiceModeTCP{Port: 80, PROXYProtocolVersion: 2})
		if err != nil {
			log.Error("listen service", "service", *service, "err", err)
			os.Exit(1)
		}
		svcLn, svcFQDN = proxyListener(sl), strings.TrimSuffix(sl.FQDN, ".")
		log.Info("serving as Tailscale Service", "service", *service, "fqdn", svcFQDN)
	}

	scheme := "http"
	if *https {
		scheme = "https"
	}
	h := &jithttp.Server{
		Svc:      svc,
		Resolver: &jit.WhoIsResolver{Client: lc, Timeout: 5 * time.Second},
		TS:       ts,
		Setup:    checker,
		Okta:     oktaSetup,
		Google:   googleSetup,
		JITTag:   *jitTag,
		BaseURL:  scheme + "://" + cmp.Or(svcFQDN, dns, *hostname),
		Hosts:    append(append([]string{*hostname, dns, strings.Split(dns, ".")[0]}, ips...), hostList(*extraHosts, *service, svcFQDN)...),
		Log:      log,
	}
	// Slack, if set up (on the Slack page or in the env file): jitd dials
	// out to Slack, so nothing here listens for it.
	bot := &slackbot.Bot{Svc: svc, Log: log, BaseURL: h.BaseURL, EnvFile: *envFile}
	svc.Notify = bot
	bot.Start(ctx)
	h.Slack = bot
	h.MCP = (&jitmcp.Server{Svc: svc, Resolver: h.Resolver, BaseURL: h.BaseURL, Version: version, Log: log}).Handler()
	var ln net.Listener
	if *https {
		ln, err = srv.ListenTLS("tcp", ":443")
		if err == nil {
			// Plain HTTP only redirects, so old links and "http://jit" keep working.
			var plain net.Listener
			if plain, err = srv.Listen("tcp", ":80"); err == nil {
				redirect := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, h.BaseURL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
				})}
				go redirect.Serve(plain)
				defer redirect.Close()
			}
		}
	} else {
		ln, err = srv.Listen("tcp", ":80")
	}
	if err != nil {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
	hs := &http.Server{Handler: h.Handler(), ReadHeaderTimeout: 10 * time.Second}
	if svcLn != nil {
		go hs.Serve(svcLn)
	}

	go func() {
		svc.ExpireDue()
		t := time.NewTicker(*expiryInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				svc.ExpireDue()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()

	log.Info("serving", "url", h.BaseURL+"/")
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}

// defaultEnvFile is <user config dir>/jitd/env, e.g. ~/.config/jitd/env.
func defaultEnvFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "jitd.env"
	}
	return filepath.Join(dir, "jitd", "env")
}

// hostList is the -hosts names plus the Service's short name (svc:jit -> jit) and FQDN.
func hostList(extra, service, svcFQDN string) []string {
	var out []string
	for _, h := range strings.Split(extra, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	if name := strings.TrimPrefix(service, "svc:"); service != "" {
		out = append(out, name)
	}
	if svcFQDN != "" {
		out = append(out, svcFQDN)
	}
	return out
}
