package stockweb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeStockRouter struct {
	mu           sync.Mutex
	password     string
	loginToken   string
	activeToken  string
	requirePremp bool
	preempted    bool
	loggedIn     bool
	loginCalls   int
	logoutCalls  int
	lastPostTok  string

	natMode         string
	fwDualStack     bool
	fwAntiAttack    string
	fwIPv4Enable    string
	fwIPv6Enable    string
	fwIPv4Level     string
	fwIPv6Level     string
	rebootEnable    string
	rebootDay       string
	rebootTime      string
	roam24          string
	roam5           string
	roamHasMaster   bool
	roamLegacy      string
	roamBtm         string
	roamKick        string
	roamVBSS        string
	dmzInstID       string
	dmzEnable       string
	dmzIP           string
	qosEnable       string
	qosRules        map[string]map[string]string
	nextQoSSeq      int
	sambaEnable     string
	sambaAutoRun    string
	sambaPassSecret string
}

func newFakeStockRouter(password string) *fakeStockRouter {
	return &fakeStockRouter{
		password:        password,
		loginToken:      "12345678",
		natMode:         "3",
		fwDualStack:     true,
		fwAntiAttack:    "1",
		fwIPv4Enable:    "1",
		fwIPv6Enable:    "1",
		fwIPv4Level:     "High",
		fwIPv6Level:     "Middle",
		rebootEnable:    "0",
		rebootDay:       "64",  // sun
		rebootTime:      "240", // 04:00
		roam24:          "-75",
		roam5:           "-72",
		roamHasMaster:   true,
		roamLegacy:      "1",
		roamBtm:         "1",
		roamKick:        "1",
		roamVBSS:        "0",
		dmzInstID:       "IGD.FWDMZ1",
		dmzEnable:       "0",
		dmzIP:           "192.168.5.50",
		qosEnable:       "0",
		qosRules:        map[string]map[string]string{},
		sambaEnable:     "0",
		sambaAutoRun:    "0",
		sambaPassSecret: "TOP-SECRET-SAMBA-PW",
	}
}

func (f *fakeStockRouter) xmlInst(obj string, insts ...map[string]string) string {
	var b strings.Builder
	b.WriteString("<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR><")
	b.WriteString(obj)
	b.WriteString(">")
	for _, m := range insts {
		b.WriteString("<Instance>")
		for k, v := range m {
			fmt.Fprintf(&b, "<ParaName>%s</ParaName><ParaValue>%s</ParaValue>", k, v)
		}
		b.WriteString("</Instance>")
	}
	b.WriteString("</")
	b.WriteString(obj)
	b.WriteString("></ajax_response_xml_root>")
	return b.String()
}

func (f *fakeStockRouter) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		q := r.URL.Query()
		typ := q.Get("_type")
		tag := q.Get("_tag")

		if typ == "" && tag == "" {
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sid-init"})
			w.WriteHeader(http.StatusOK)
			return
		}
		if typ == "loginsceneData" && tag == "login_token_json" {
			f.activeToken = "tok-pre"
			w.Header().Set("x_xsrf_token", f.activeToken)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"_sessionToken": f.activeToken,
				"logintoken":    f.loginToken,
			})
			return
		}
		if typ == "loginData" && tag == "login_entry" {
			_ = r.ParseForm()
			want := sha256.Sum256([]byte(f.password + f.loginToken))
			if r.FormValue("Password") != hex.EncodeToString(want[:]) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"loginErrMsg": "密码错误",
				})
				return
			}
			f.loginCalls++
			if f.requirePremp && !f.preempted {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"loginErrType": "e_exceed_max_user_preempt",
				})
				return
			}
			f.loggedIn = true
			f.activeToken = fmt.Sprintf("tok-%d", f.loginCalls)
			w.Header().Set("x_xsrf_token", f.activeToken)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sess_token":         f.activeToken,
				"login_need_refresh": true,
			})
			return
		}
		if typ == "hiddenData" && tag == "vue_userif_data" {
			_, _ = w.Write([]byte(`<ajax_response_xml_root><ParaName>preempt_sessid</ParaName><ParaValue>preempt-42</ParaValue></ajax_response_xml_root>`))
			return
		}
		if typ == "loginData" && tag == "login_preempt" {
			_ = r.ParseForm()
			if r.FormValue("preempt_sessid") != "preempt-42" {
				_ = json.NewEncoder(w).Encode(map[string]any{"loginErrMsg": "bad preempt"})
				return
			}
			f.preempted = true
			f.loggedIn = true
			f.activeToken = "tok-preempted"
			w.Header().Set("x_xsrf_token", f.activeToken)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sess_token":         f.activeToken,
				"login_need_refresh": true,
			})
			return
		}

		if !f.loggedIn {
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID><IF_ERRORSTR>SessionTimeout</IF_ERRORSTR></ajax_response_xml_root>`))
			return
		}

		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			f.lastPostTok = r.FormValue("_sessionTOKEN")
			if f.lastPostTok != f.activeToken {
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID><IF_ERRORSTR>CSRFTokenMismatch</IF_ERRORSTR></ajax_response_xml_root>`))
				return
			}
			// Rotate token on every POST just like real stock httpd.
			f.activeToken = f.activeToken + "x"
			w.Header().Set("x_xsrf_token", f.activeToken)
		}

		switch tag {
		case "vue_logout_data", "logout_entry":
			f.loggedIn = false
			f.logoutCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"need_refresh": true})
		case "vue_nowversion_lua":
			_, _ = w.Write([]byte(f.xmlInst("OBJ_DEVINFO_ID", map[string]string{
				"ModelName":   "ZXSLC SR7110",
				"SoftwareVer": "V1.0.0.4B8.8000",
			})))
		case "natmode_data":
			if r.Method == http.MethodPost {
				f.natMode = r.FormValue("NatMode")
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_FW_NATMODE_ID", map[string]string{"NatMode": f.natMode})))
		case "security_firewall_data":
			if r.Method == http.MethodPost {
				f.fwAntiAttack = r.FormValue("AntiAttack")
				if f.fwDualStack {
					f.fwIPv4Enable = r.FormValue("Ipv4Enable")
					f.fwIPv6Enable = r.FormValue("Ipv6Enable")
					if v := r.FormValue("Ipv4Level"); v != "" {
						f.fwIPv4Level = v
					}
					if v := r.FormValue("Ipv6Level"); v != "" {
						f.fwIPv6Level = v
					}
				}
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_FWLEVEL_ID", map[string]string{
				"AntiAttack": f.fwAntiAttack,
				"Ipv4Enable": f.fwIPv4Enable,
				"Ipv6Enable": f.fwIPv6Enable,
				"Ipv4Level":  f.fwIPv4Level,
				"Ipv6Level":  f.fwIPv6Level,
			})))
		case "smart_restart_data":
			if r.Method == http.MethodPost {
				f.rebootEnable = r.FormValue("Enable")
				f.rebootDay = r.FormValue("Day")
				f.rebootTime = r.FormValue("RealTime1")
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_SMART_REBOOT_ID", map[string]string{
				"Enable":    f.rebootEnable,
				"Day":       f.rebootDay,
				"RealTime1": f.rebootTime,
			})))
		case "mesh_threshold_data":
			if r.Method == http.MethodPost {
				f.roam24 = r.FormValue("RoamRssiLmt24G")
				f.roam5 = r.FormValue("RoamRssiLmt5G")
				if f.roamHasMaster {
					if v := r.FormValue("EnLegacyStaRoam"); v != "" {
						f.roamLegacy = v
					}
					if v := r.FormValue("EnBtmKickoff"); v != "" {
						f.roamBtm = v
					}
					if v := r.FormValue("EnRoamKick"); v != "" {
						f.roamKick = v
					}
					if v := r.FormValue("EnVbss"); v != "" {
						f.roamVBSS = v
					}
				}
			}
			var b strings.Builder
			b.WriteString("<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR>")
			b.WriteString("<OBJ_MULTIAP_ROAM_ID><Instance>")
			fmt.Fprintf(&b, "<ParaName>RoamRssiLmt24G</ParaName><ParaValue>%s</ParaValue>", f.roam24)
			fmt.Fprintf(&b, "<ParaName>RoamRssiLmt5G</ParaName><ParaValue>%s</ParaValue>", f.roam5)
			if f.roamHasMaster {
				fmt.Fprintf(&b, "<ParaName>EnLegacyStaRoam</ParaName><ParaValue>%s</ParaValue>", f.roamLegacy)
			}
			b.WriteString("</Instance></OBJ_MULTIAP_ROAM_ID>")
			if f.roamHasMaster {
				b.WriteString("<OBJ_MULTIAP_MASTERCFG_ID><Instance>")
				fmt.Fprintf(&b, "<ParaName>EnBtmKickoff</ParaName><ParaValue>%s</ParaValue>", f.roamBtm)
				fmt.Fprintf(&b, "<ParaName>EnRoamKick</ParaName><ParaValue>%s</ParaValue>", f.roamKick)
				fmt.Fprintf(&b, "<ParaName>EnVbss</ParaName><ParaValue>%s</ParaValue>", f.roamVBSS)
				b.WriteString("</Instance></OBJ_MULTIAP_MASTERCFG_ID>")
			}
			b.WriteString("</ajax_response_xml_root>")
			_, _ = w.Write([]byte(b.String()))
		case "localnet_dmz_lua":
			if r.Method == http.MethodPost {
				f.dmzEnable = r.FormValue("Enable")
				f.dmzIP = r.FormValue("InternalClient")
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_FWDMZ_ID", map[string]string{
				"_InstID":        f.dmzInstID,
				"Enable":         f.dmzEnable,
				"InternalClient": f.dmzIP,
			})))
		case "localnet_qosdyn_lua":
			if r.Method == http.MethodPost {
				f.qosEnable = r.FormValue("Enable")
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_QOSDYN_ID", map[string]string{"Enable": f.qosEnable})))
		case "localnet_qosdyn_bandwithrule_lua":
			if r.Method == http.MethodPost {
				act := r.FormValue("IF_ACTION")
				id := r.FormValue("_InstID")
				switch act {
				case "Apply":
					if id == "" || id == "-1" {
						f.nextQoSSeq++
						id = fmt.Sprintf("DEV.QOS.BCRULE%d", f.nextQoSSeq)
					}
					f.qosRules[id] = map[string]string{
						"_InstID":             id,
						"MACDev":              r.FormValue("MACDev"),
						"UserName":            r.FormValue("UserName"),
						"BandwithRateMaxDown": r.FormValue("BandwithRateMaxDown"),
						"BandwithRateMaxUp":   r.FormValue("BandwithRateMaxUp"),
					}
				case "Delete":
					delete(f.qosRules, id)
				}
			}
			insts := make([]map[string]string, 0, len(f.qosRules))
			for _, m := range f.qosRules {
				insts = append(insts, m)
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_QOS_BCRULE_ID", insts...)))
		case "localnet_qosdyn_rulebymac":
			mac := strings.ToUpper(strings.TrimSpace(q.Get("_InstID")))
			rows := []map[string]any{}
			for id, m := range f.qosRules {
				if strings.EqualFold(m["MACDev"], mac) {
					rows = append(rows, map[string]any{
						"ViewName":            id,
						"MACDev":              m["MACDev"],
						"UserName":            m["UserName"],
						"BandwithRateMaxDown": m["BandwithRateMaxDown"],
						"BandwithRateMaxUp":   m["BandwithRateMaxUp"],
					})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"OBJ_QOS_BCRULE_BYMAC": rows})
		case "vue_samba_lua":
			if r.Method == http.MethodPost {
				f.sambaEnable = r.FormValue("EnableSmb")
				f.sambaAutoRun = r.FormValue("AutoRun")
			}
			_, _ = w.Write([]byte(f.xmlInst("OBJ_SAMBACFG_ID", map[string]string{
				"EnableSmb": f.sambaEnable,
				"AutoRun":   f.sambaAutoRun,
				"AuthType":  "1",
				"UserName":  "admin",
				"PassWord":  f.sambaPassSecret,
			})))
		default:
			http.NotFound(w, r)
		}
	})
}

func TestVerifyCredIsolationPreemptAndAllSevenDomains(t *testing.T) {
	// Guard: even if HTTP_PROXY is set in the environment, stockweb MUST bypass proxies (loopback direct).
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	router := newFakeStockRouter("router-secret-123")
	router.requirePremp = true
	srv := httptest.NewServer(router.handler())
	t.Cleanup(srv.Close)

	credPath := filepath.Join(t.TempDir(), "stock-web.cred")
	svc := NewService(ServiceOptions{
		BaseURL:  srv.URL,
		CredPath: credPath,
	})

	// 1. Wrong password is rejected and leaves no credential file.
	if _, err := svc.VerifyAndSave(context.Background(), "wrong-pw", false); !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("wrong password err=%v want ErrLoginRejected", err)
	}
	if _, err := os.Stat(credPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cred file must not exist after failed verify: %v", err)
	}

	// 2. Correct password succeeds (including session preemption), persists 0600 cred, and logs out immediately.
	meta, err := svc.VerifyAndSave(context.Background(), "router-secret-123", false)
	if err != nil {
		t.Fatalf("VerifyAndSave: %v", err)
	}
	if !meta.Saved || meta.Model != "ZXSLC SR7110" || meta.Firmware != "V1.0.0.4B8.8000" {
		t.Fatalf("meta=%+v", meta)
	}
	fi, err := os.Stat(credPath)
	if err != nil {
		t.Fatalf("stat cred: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("cred perm=%o want 0600", fi.Mode().Perm())
	}
	if router.loggedIn || router.logoutCalls == 0 {
		t.Fatalf("expected immediate logout after verify: loggedIn=%v logouts=%d", router.loggedIn, router.logoutCalls)
	}

	// 3. Read all 7 sections; verify Samba password is NEVER exposed.
	snap, err := svc.ReadStatus(context.Background(), nil)
	if err != nil {
		t.Fatalf("ReadStatus: %v", err)
	}
	rawJSON, _ := json.Marshal(snap)
	if strings.Contains(string(rawJSON), router.sambaPassSecret) || strings.Contains(string(rawJSON), "router-secret-123") {
		t.Fatalf("secret leaked in ReadStatus JSON: %s", rawJSON)
	}
	if snap.NATMode == nil || snap.NATMode.Mode != "port_restricted" {
		t.Fatalf("nat=%+v", snap.NATMode)
	}
	if snap.SmartReboot == nil || len(snap.SmartReboot.Days) != 1 || snap.SmartReboot.Days[0] != "sun" || snap.SmartReboot.Time != "04:00" {
		t.Fatalf("smart_reboot=%+v", snap.SmartReboot)
	}

	// 4. Dry-run NAT mode leaves router unchanged; apply updates it and logs out.
	dr, err := svc.Manage(context.Background(), ManageRequest{Target: "nat_mode", NATMode: "fullcone", DryRun: true})
	if err != nil || !dr.DryRun || dr.Applied || len(dr.Changes) != 1 {
		t.Fatalf("dry-run nat=%+v err=%v", dr, err)
	}
	if router.natMode != "3" {
		t.Fatalf("dry-run mutated router natMode=%s", router.natMode)
	}
	ap, err := svc.Manage(context.Background(), ManageRequest{Target: "nat_mode", NATMode: "fullcone", DryRun: false})
	if err != nil || !ap.Applied || router.natMode != "1" {
		t.Fatalf("apply nat=%+v err=%v natMode=%s", ap, err, router.natMode)
	}

	// 5. Firewall partial patch preserves untouched fields.
	fFalse := false
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target:     "firewall",
		AntiAttack: &fFalse,
		IPv6Level:  "Low",
		DryRun:     false,
	}); err != nil {
		t.Fatalf("firewall apply: %v", err)
	}
	if router.fwAntiAttack != "0" || router.fwIPv4Level != "High" || router.fwIPv6Level != "Low" {
		t.Fatalf("firewall state mismatch: anti=%s v4=%s v6=%s", router.fwAntiAttack, router.fwIPv4Level, router.fwIPv6Level)
	}

	// 6. Smart reboot weekday bitmask + HH:MM apply.
	tTrue := true
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target: "smart_reboot",
		Enable: &tTrue,
		Days:   []string{"mon", "thu"},
		Time:   "03:30",
		DryRun: false,
	}); err != nil {
		t.Fatalf("smart_reboot apply: %v", err)
	}
	// mon=32 + thu=4 = 36, 03:30 = 210
	if router.rebootEnable != "1" || router.rebootDay != "36" || router.rebootTime != "210" {
		t.Fatalf("reboot state mismatch: en=%s day=%s time=%s", router.rebootEnable, router.rebootDay, router.rebootTime)
	}

	// 7. Mesh roam thresholds + SR7011-style router without master flags.
	r24, r5 := -70, -68
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target:         "mesh_roam",
		RSSI24G:        &r24,
		RSSI5G:         &r5,
		SignalConverse: &fFalse,
		VBSS:           &tTrue,
		DryRun:         false,
	}); err != nil {
		t.Fatalf("mesh_roam apply: %v", err)
	}
	if router.roam24 != "-70" || router.roam5 != "-68" || router.roamBtm != "0" || router.roamVBSS != "1" {
		t.Fatalf("mesh state mismatch: 24=%s 5=%s btm=%s vbss=%s", router.roam24, router.roam5, router.roamBtm, router.roamVBSS)
	}
	router.roamHasMaster = false
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target:         "mesh_roam",
		SignalConverse: &tTrue,
		DryRun:         true,
	}); err == nil {
		t.Fatal("expected unsupported signal_converse error on SR7011-style firmware")
	}

	// 8. DMZ rejects non-LAN IP and applies valid LAN IP.
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "dmz", Enable: &tTrue, DMZIP: "8.8.8.8", DryRun: false}); err == nil {
		t.Fatal("public IP accepted for DMZ")
	}
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "dmz", Enable: &tTrue, DMZIP: "192.168.5.99", DryRun: false}); err != nil {
		t.Fatalf("dmz apply: %v", err)
	}
	if router.dmzEnable != "1" || router.dmzIP != "192.168.5.99" {
		t.Fatalf("dmz mismatch: en=%s ip=%s", router.dmzEnable, router.dmzIP)
	}

	// 9. Per-MAC stock bandwidth limit set + update + delete.
	down, up := 50.5, 10.0
	res, err := svc.Manage(context.Background(), ManageRequest{
		Target:    "mac_rate_limit",
		Action:    "set",
		MAC:       "aa-bb-cc-dd-ee-01",
		DownMbps:  &down,
		UpMbps:    &up,
		EnableQoS: &tTrue,
		DryRun:    false,
	})
	if err != nil || !res.Applied || router.qosEnable != "1" || len(router.qosRules) != 1 {
		t.Fatalf("mac_rate_limit set=%+v err=%v rules=%+v", res, err, router.qosRules)
	}
	snap2, err := svc.ReadStatus(context.Background(), []string{"mac_rate_limits"})
	if err != nil || snap2.MACRateLimits == nil || len(snap2.MACRateLimits.Rules) != 1 || snap2.MACRateLimits.Rules[0].DownKbps != 50500 {
		t.Fatalf("mac_rate_limits read=%+v err=%v", snap2.MACRateLimits, err)
	}
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target: "mac_rate_limit",
		Action: "delete",
		MAC:    "AA:BB:CC:DD:EE:01",
		DryRun: false,
	}); err != nil || len(router.qosRules) != 0 {
		t.Fatalf("mac_rate_limit delete err=%v rules=%+v", err, router.qosRules)
	}

	// 10. Samba toggle works without touching secret password.
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "samba", Enable: &tTrue, AutoRun: &tTrue, DryRun: false}); err != nil {
		t.Fatalf("samba apply: %v", err)
	}
	if router.sambaEnable != "1" || router.sambaAutoRun != "1" || router.sambaPassSecret != "TOP-SECRET-SAMBA-PW" {
		t.Fatalf("samba state=%s/%s", router.sambaEnable, router.sambaAutoRun)
	}

	// 11. Non-loopback BaseURL is rejected.
	if _, err := NewClient(ClientConfig{BaseURL: "http://192.168.5.1:80"}); err == nil {
		t.Fatal("non-loopback host accepted")
	}

	// 12. ClearCredential removes the 0600 file cleanly.
	if err := svc.ClearCredential(); err != nil {
		t.Fatalf("ClearCredential: %v", err)
	}
	if svc.CredMeta().Saved {
		t.Fatal("CredMeta still reports saved after ClearCredential")
	}
}

func TestStockWebAuditEdgeCasesAndConcurrency(t *testing.T) {
	// 1. Strict XML parser rejects truncated/malformed XML and missing write acks.
	if _, err := ParseVueXML([]byte(`<ajax_response_xml_root><OBJ_FW_NATMODE_ID><Instance>`)); err == nil {
		t.Fatal("truncated XML accepted")
	}
	noAck, err := ParseVueXML([]byte(`<ajax_response_xml_root><OBJ_FW_NATMODE_ID></OBJ_FW_NATMODE_ID></ajax_response_xml_root>`))
	if err != nil {
		t.Fatalf("unexpected parse err: %v", err)
	}
	if err := noAck.CheckWriteAck(); err == nil {
		t.Fatal("missing write ack accepted")
	}

	// 2. Raw firmware error text is sanitized (never echoed verbatim).
	secretErrDoc, err := ParseVueXML([]byte(`<ajax_response_xml_root><IF_ERRORID>-9</IF_ERRORID><IF_ERRORSTR>RAW_INTERNAL_SECRET_DIAG</IF_ERRORSTR><IF_ERRORPARAM>secret_param_123</IF_ERRORPARAM></ajax_response_xml_root>`))
	if err != nil {
		t.Fatal(err)
	}
	if cerr := secretErrDoc.CheckError(); cerr == nil || strings.Contains(cerr.Error(), "RAW_INTERNAL_SECRET_DIAG") || strings.Contains(cerr.Error(), "secret_param_123") {
		t.Fatalf("firmware error leaked raw text: %v", cerr)
	}

	// 3. Mixed Mesh flags preserved on RSSI-only edit; disabled dual-stack firewall rejects level edit before preview;
	//    legacy single-stack firewall and QoS username preservation + nil EnableQoS guard.
	router := newFakeStockRouter("pw-edge-1")
	router.roamLegacy = "1"
	router.roamBtm = "0"
	router.roamKick = "1"
	router.roamVBSS = "1"
	router.fwIPv4Enable = "0"
	router.qosRules["DEV.QOS.BCRULE9"] = map[string]string{
		"_InstID":             "DEV.QOS.BCRULE9",
		"MACDev":              "AA:BB:CC:DD:EE:09",
		"UserName":            "客厅电视",
		"BandwithRateMaxDown": "20000",
		"BandwithRateMaxUp":   "5000",
	}

	srv := httptest.NewServer(router.handler())
	t.Cleanup(srv.Close)

	credPath := filepath.Join(t.TempDir(), "stock-web.cred")
	svc := NewService(ServiceOptions{BaseURL: srv.URL, CredPath: credPath})
	if _, err := svc.VerifyAndSave(context.Background(), "pw-edge-1", false); err != nil {
		t.Fatalf("VerifyAndSave: %v", err)
	}

	// RSSI-only update MUST preserve mixed raw flags (1, 0, 1) and VBSS (1).
	r24 := -73
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "mesh_roam", RSSI24G: &r24, DryRun: false}); err != nil {
		t.Fatalf("mesh RSSI-only update: %v", err)
	}
	if router.roam24 != "-73" || router.roamLegacy != "1" || router.roamBtm != "0" || router.roamKick != "1" || router.roamVBSS != "1" {
		t.Fatalf("mixed mesh flags clobbered: legacy=%s btm=%s kick=%s vbss=%s", router.roamLegacy, router.roamBtm, router.roamKick, router.roamVBSS)
	}

	// Changing ipv4_level while ipv4_enable=0 must fail before preview.
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "firewall", IPv4Level: "Low", DryRun: true}); err == nil {
		t.Fatal("expected rejection when editing ipv4_level while ipv4 firewall is disabled")
	}

	// Updating existing MAC rule preserves UserName ("客厅电视"); qos_toggle without EnableQoS fails cleanly without panic.
	newDown := 30.0
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target:   "mac_rate_limit",
		Action:   "set",
		MAC:      "AA:BB:CC:DD:EE:09",
		DownMbps: &newDown,
		DryRun:   false,
	}); err != nil {
		t.Fatalf("update existing MAC rule: %v", err)
	}
	if got := router.qosRules["DEV.QOS.BCRULE9"]["UserName"]; got != "客厅电视" {
		t.Fatalf("UserName overwritten: got %q want 客厅电视", got)
	}
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "mac_rate_limit", Action: "qos_toggle", DryRun: false}); err == nil {
		t.Fatal("qos_toggle with nil EnableQoS must return error")
	}

	// 4. Unsuccessful logout is surfaced as warning and lastErr (not silently swallowed).
	failLogoutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := r.URL.Query().Get("_tag")
		if tag == "vue_logout_data" || tag == "logout_entry" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"need_refresh":false}`))
			return
		}
		router.handler().ServeHTTP(w, r)
	}))
	t.Cleanup(failLogoutSrv.Close)
	svcFailLogout := NewService(ServiceOptions{BaseURL: failLogoutSrv.URL, CredPath: credPath})
	snap, err := svcFailLogout.ReadStatus(t.Context(), []string{"nat_mode"})
	if err != nil || len(snap.Warnings) != 1 {
		t.Fatalf("missing logout warning: %+v %v", snap, err)
	}
	resLogout, err := svcFailLogout.Manage(context.Background(), ManageRequest{Target: "nat_mode", NATMode: "fullcone", DryRun: true})
	if err != nil {
		t.Fatalf("dry-run with failed logout returned unexpected err: %v", err)
	}
	if len(resLogout.Warnings) == 0 || !strings.Contains(strings.Join(resLogout.Warnings, " "), "登出") || svcFailLogout.LastError() == "" {
		t.Fatalf("expected logout warning & lastErr, warnings=%v lastErr=%q", resLogout.Warnings, svcFailLogout.LastError())
	}

	// 5. Concurrent VerifyAndSave / ReadStatus / ClearCredential stays race-free under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = svc.VerifyAndSave(context.Background(), "pw-edge-1", false)
		}()
		go func() {
			defer wg.Done()
			_, _ = svc.ReadStatus(context.Background(), []string{"nat_mode"})
		}()
		go func() {
			defer wg.Done()
			_ = svc.ClearCredential()
		}()
	}
	wg.Wait()
}

func TestStockWebAudit3Hardening(t *testing.T) {
	// 1. Strict XML rejects multi-root, conflicting error codes, and trailing garbage.
	for _, badXML := range []string{
		`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root><extra><IF_ERRORID>-1</IF_ERRORID></extra>`,
		`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORID>-1</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`,
		`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>TRAILING_GARBAGE`,
	} {
		if _, err := ParseVueXML([]byte(badXML)); err == nil {
			t.Fatalf("expected strict XML error for %q", badXML)
		}
	}

	// 2. Login rejects loginErrMsg even when login_need_refresh=true, and does not save credential.
	errRefreshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("_tag") {
		case "login_token_json":
			_ = json.NewEncoder(w).Encode(map[string]any{"_sessionToken": "t0", "logintoken": "salt"})
		case "login_entry":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"loginErrMsg":        "wrong password",
				"login_need_refresh": true,
			})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(errRefreshSrv.Close)
	badCredPath := filepath.Join(t.TempDir(), "stock-web.cred")
	svcErrRefresh := NewService(ServiceOptions{BaseURL: errRefreshSrv.URL, CredPath: badCredPath})
	if _, err := svcErrRefresh.VerifyAndSave(context.Background(), "bad-pw", false); !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("expected ErrLoginRejected when loginErrMsg+login_need_refresh=true, got %v", err)
	}
	if svcErrRefresh.CredMeta().Saved {
		t.Fatal("credential must not be saved when login returned loginErrMsg")
	}

	// 3. Transport/redirect parse errors never leak raw router response text.
	leakSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 302 Found\r\nLocation: http://[::1:SECRET_ROUTER_LEAK_MARKER\r\nContent-Length: 0\r\n\r\n")
		_ = buf.Flush()
	}))
	t.Cleanup(leakSrv.Close)
	svcLeak := NewService(ServiceOptions{BaseURL: leakSrv.URL, CredPath: filepath.Join(t.TempDir(), "leak.cred")})
	if _, err := svcLeak.VerifyAndSave(context.Background(), "pw", false); err == nil ||
		strings.Contains(err.Error(), "SECRET_ROUTER_LEAK_MARKER") ||
		strings.Contains(svcLeak.LastError(), "SECRET_ROUTER_LEAK_MARKER") {
		t.Fatalf("transport error leaked router bytes: err=%v lastErr=%q", err, svcLeak.LastError())
	}

	// 4. Missing fields in firewall (Ipv4Enable) and mesh_roam (RoamRssiLmt5G) reject partial edits instead of zeroing.
	router := newFakeStockRouter("pw-audit3")
	missingMode := ""
	wrongMACDeleted := false
	failQoSRuleWrite := false
	failQoSStatusRead := false
	logoutFallbackTok := ""
	failBothOpAndLogout := false

	customSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := r.URL.Query().Get("_tag")
		if tag == "security_firewall_data" && missingMode == "fw_missing_v4" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(router.xmlInst("OBJ_FWLEVEL_ID", map[string]string{
				"AntiAttack": "1",
				"Ipv6Enable": "1",
				"Ipv6Level":  "Middle",
			})))
			return
		}
		if tag == "mesh_threshold_data" && missingMode == "mesh_missing_5g" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(router.xmlInst("OBJ_MULTIAP_ROAM_ID", map[string]string{
				"RoamRssiLmt24G": "-75",
			})))
			return
		}
		if tag == "localnet_qosdyn_rulebymac" && missingMode == "wrong_mac" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"OBJ_QOS_BCRULE_BYMAC": []map[string]any{{
					"ViewName":            "DEV.QOS.OTHER_DEVICE",
					"MACDev":              "FF:EE:DD:CC:BB:AA",
					"BandwithRateMaxDown": "10000",
					"BandwithRateMaxUp":   "5000",
				}},
			})
			return
		}
		if tag == "localnet_qosdyn_bandwithrule_lua" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.FormValue("IF_ACTION") == "Delete" && r.FormValue("_InstID") == "DEV.QOS.OTHER_DEVICE" {
				wrongMACDeleted = true
			}
			if failQoSRuleWrite && r.FormValue("IF_ACTION") == "Apply" {
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>-3</IF_ERRORID><IF_ERRORSTR>FAIL</IF_ERRORSTR></ajax_response_xml_root>`))
				return
			}
		}
		if tag == "localnet_qosdyn_lua" && failQoSStatusRead && r.Method == http.MethodGet {
			http.Error(w, "fail", http.StatusInternalServerError)
			return
		}
		if tag == "vue_logout_data" && missingMode == "logout_rotate" {
			router.mu.Lock()
			router.activeToken = "tok-rotated-logout"
			w.Header().Set("x_xsrf_token", router.activeToken)
			router.mu.Unlock()
			_, _ = w.Write([]byte(`{"need_refresh":false}`))
			return
		}
		if tag == "logout_entry" && missingMode == "logout_rotate" {
			_ = r.ParseForm()
			logoutFallbackTok = r.FormValue("_sessionTOKEN")
			router.handler().ServeHTTP(w, r)
			return
		}
		if failBothOpAndLogout {
			if tag == "natmode_data" && r.Method == http.MethodPost {
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID><IF_ERRORSTR>FAIL</IF_ERRORSTR></ajax_response_xml_root>`))
				return
			}
			if tag == "vue_logout_data" || tag == "logout_entry" {
				_, _ = w.Write([]byte(`{"need_refresh":false}`))
				return
			}
		}
		router.handler().ServeHTTP(w, r)
	}))
	t.Cleanup(customSrv.Close)

	credPath := filepath.Join(t.TempDir(), "stock-web.cred")
	svc := NewService(ServiceOptions{BaseURL: customSrv.URL, CredPath: credPath})
	if _, err := svc.VerifyAndSave(context.Background(), "pw-audit3", false); err != nil {
		t.Fatalf("VerifyAndSave: %v", err)
	}

	// Missing Ipv4Enable must refuse AntiAttack-only edit.
	missingMode = "fw_missing_v4"
	tFalse := false
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "firewall", AntiAttack: &tFalse, DryRun: false}); err == nil {
		t.Fatal("expected rejection when Ipv4Enable is missing from firewall response")
	}

	// Missing RoamRssiLmt5G must refuse 2.4G-only edit.
	missingMode = "mesh_missing_5g"
	r24 := -70
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "mesh_roam", RSSI24G: &r24, DryRun: false}); err == nil {
		t.Fatal("expected rejection when RoamRssiLmt5G is missing from mesh response")
	}

	// JSON fallback returning a different MAC must abort without issuing Delete on the wrong instance.
	missingMode = "wrong_mac"
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target: "mac_rate_limit",
		Action: "delete",
		MAC:    "11:22:33:44:55:66",
		DryRun: false,
	}); err == nil {
		t.Fatal("expected mismatch error when rulebymac returns another device's MAC")
	}
	if wrongMACDeleted {
		t.Fatal("sent Delete for wrong device instance!")
	}
	missingMode = ""

	// Mixed Mesh flags (1,0,1) + explicit signal_converse=false must NOT report no_change.
	router.roamLegacy, router.roamBtm, router.roamKick = "1", "0", "1"
	resMesh, err := svc.Manage(context.Background(), ManageRequest{Target: "mesh_roam", SignalConverse: &tFalse, DryRun: false})
	if err != nil || resMesh.NoChange || !resMesh.Applied {
		t.Fatalf("expected mixed mesh flags to apply false, res=%+v err=%v", resMesh, err)
	}
	if router.roamLegacy != "0" || router.roamBtm != "0" || router.roamKick != "0" {
		t.Fatalf("mixed mesh flags not cleared: %s/%s/%s", router.roamLegacy, router.roamBtm, router.roamKick)
	}

	// QoS read failure must block qos_toggle instead of assuming disabled.
	failQoSStatusRead = true
	tTrue := true
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "mac_rate_limit", Action: "qos_toggle", EnableQoS: &tTrue, DryRun: false}); err == nil {
		t.Fatal("expected error when QoS master switch read failed")
	}
	failQoSStatusRead = false

	// QoS step-2 rule write failure must roll back the QoS master switch to its prior value.
	router.qosEnable = "0"
	failQoSRuleWrite = true
	down, up := 20.0, 10.0
	if _, err := svc.Manage(context.Background(), ManageRequest{
		Target:    "mac_rate_limit",
		Action:    "set",
		MAC:       "AA:BB:CC:DD:EE:77",
		DownMbps:  &down,
		UpMbps:    &up,
		EnableQoS: &tTrue,
		DryRun:    false,
	}); err == nil || !strings.Contains(err.Error(), "回滚") {
		t.Fatalf("expected rolled-back error on step-2 QoS write failure, got %v", err)
	}
	if router.qosEnable != "0" {
		t.Fatalf("QoS master switch was not rolled back after rule write failure: got %s", router.qosEnable)
	}
	failQoSRuleWrite = false

	// Fallback logout must send rotated CSRF token from vue_logout_data.
	missingMode = "logout_rotate"
	if _, err := svc.ReadStatus(context.Background(), []string{"nat_mode"}); err != nil {
		t.Fatalf("ReadStatus with rotated logout token: %v", err)
	}
	if logoutFallbackTok != "tok-rotated-logout" {
		t.Fatalf("fallback logout sent stale token %q, want tok-rotated-logout", logoutFallbackTok)
	}
	missingMode = ""

	// Dual failure (operation + logout) must preserve logout warning in error and LastError.
	failBothOpAndLogout = true
	if _, err := svc.Manage(context.Background(), ManageRequest{Target: "nat_mode", NATMode: "fullcone", DryRun: false}); err == nil || !strings.Contains(err.Error(), "登出") {
		t.Fatalf("dual failure lost logout warning: %v", err)
	}
	if !strings.Contains(svc.LastError(), "登出") {
		t.Fatalf("LastError lost logout warning on dual failure: %q", svc.LastError())
	}
	failBothOpAndLogout = false
}

func auditService(t *testing.T, handler http.Handler) *Service {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	svc := NewService(ServiceOptions{BaseURL: srv.URL, CredPath: filepath.Join(t.TempDir(), "stock.cred")})
	if _, err := svc.VerifyAndSave(t.Context(), "offline", false); err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestExplicitDisableUnknownFields(t *testing.T) {
	f := newFakeStockRouter("offline")
	responses := map[string]string{
		"natmode_data":           f.xmlInst("OBJ_FW_NATMODE_ID", map[string]string{"_InstID": "IGD"}),
		"security_firewall_data": f.xmlInst("OBJ_FWLEVEL_ID", map[string]string{"Ipv4Level": "High", "Ipv6Level": "High"}),
		"smart_restart_data":     f.xmlInst("OBJ_SMART_REBOOT_ID", map[string]string{"Day": "64", "RealTime1": "240"}),
		"localnet_dmz_lua":       f.xmlInst("OBJ_FWDMZ_ID", map[string]string{"InternalClient": "192.168.5.50"}),
		"vue_samba_lua":          f.xmlInst("OBJ_SAMBACFG_ID", map[string]string{"AuthType": "1"}),
	}
	svc := auditService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body := responses[r.URL.Query().Get("_tag")]; body != "" && r.Method == http.MethodGet {
			fmt.Fprint(w, body)
			return
		}
		f.handler().ServeHTTP(w, r)
	}))
	off := false
	for _, tc := range []struct {
		req   ManageRequest
		count int
	}{
		{ManageRequest{Target: "nat_mode", NATMode: "port_restricted"}, 1},
		{ManageRequest{Target: "firewall", AntiAttack: &off, IPv4Enable: &off, IPv6Enable: &off}, 3},
		{ManageRequest{Target: "smart_reboot", Enable: &off}, 1},
		{ManageRequest{Target: "dmz", Enable: &off}, 1},
		{ManageRequest{Target: "samba", Enable: &off, AutoRun: &off}, 2},
	} {
		res, err := svc.Manage(t.Context(), tc.req)
		if err != nil || !res.Applied || res.NoChange || len(res.Changes) != tc.count {
			t.Fatalf("%s: %+v %v", tc.req.Target, res, err)
		}
		for _, change := range res.Changes {
			if change.Before != "unknown" {
				t.Fatal(change)
			}
		}
	}
}

func TestUnknownNATMode(t *testing.T) {
	for _, raw := range []string{"", "9", "invalid"} {
		f := newFakeStockRouter("offline")
		f.natMode = raw
		svc := auditService(t, f.handler())
		snap, err := svc.ReadStatus(t.Context(), []string{"nat_mode"})
		if err != nil || snap.NATMode == nil || snap.NATMode.hasMode || snap.NATMode.Mode != "unknown" {
			t.Fatalf("raw=%q got %+v %v", raw, snap.NATMode, err)
		}
	}
}

func TestMissingRuleInstance(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	for _, body := range []string{`{}`, `{"OBJ_QOS_BCRULE_BYMAC":null}`, `{"OBJ_QOS_BCRULE_BYMAC":[]}`, "fallback"} {
		f := newFakeStockRouter("offline")
		f.qosRules["rule1"] = map[string]string{"MACDev": mac}
		svc := auditService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("_tag") == "localnet_qosdyn_rulebymac" && body != "fallback" {
				fmt.Fprint(w, body)
				return
			}
			f.handler().ServeHTTP(w, r)
		}))
		rate := 10.0
		for _, action := range []string{"set", "delete"} {
			res, err := svc.Manage(t.Context(), ManageRequest{Target: "mac_rate_limit", Action: action, MAC: mac, DownMbps: &rate, UpMbps: &rate})
			if body == "fallback" {
				if err != nil || !res.Applied {
					t.Fatalf("%s: %+v %v", action, res, err)
				}
			} else if err == nil || len(f.qosRules) != 1 {
				t.Fatalf("%s %s: %+v %v", body, action, res, err)
			}
		}
		if body == "fallback" && len(f.qosRules) != 0 {
			t.Fatal("duplicate rule")
		}
	}
}

func TestCancelledRuleWriteVerifiesRollback(t *testing.T) {
	for _, ignore := range []bool{false, true} {
		f := newFakeStockRouter("offline")
		ctx, cancel := context.WithCancel(t.Context())
		reads := 0
		svc := auditService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Query().Get("_tag") {
			case "localnet_qosdyn_bandwithrule_lua":
				if r.Method == http.MethodPost {
					cancel()
					http.Error(w, "cancelled", 500)
					return
				}
			case "localnet_qosdyn_lua":
				if r.Method == http.MethodGet {
					reads++
				} else if ignore && r.FormValue("Enable") == "0" {
					fmt.Fprint(w, f.xmlInst("OBJ_QOSDYN_ID", map[string]string{"Enable": "0"}))
					return
				}
			}
			f.handler().ServeHTTP(w, r)
		}))
		rate, on := 10.0, true
		res, err := svc.Manage(ctx, ManageRequest{Target: "mac_rate_limit", Action: "set", MAC: "02:00:00:00:00:01", DownMbps: &rate, UpMbps: &rate, EnableQoS: &on})
		cancel()
		if err == nil || reads != 2 || res.PartialFailure != ignore || f.qosEnable != bool01(ignore) {
			t.Fatalf("ignore=%v reads=%d qos=%s result=%+v err=%v", ignore, reads, f.qosEnable, res, err)
		}
	}
}

func TestLoginNeedRefreshRotatesXSRFTokenAndSanitizesCodes(t *testing.T) {
	var seenPostToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := r.URL.Query().Get("_tag")
		switch tag {
		case "":
			w.Header().Set("x_xsrf_token", "pre_login_tok")
			fmt.Fprint(w, "<html></html>")
		case "login_token_json":
			fmt.Fprint(w, `{"_sessionToken":"pre_login_tok","logintoken":"salt123"}`)
		case "login_entry":
			w.Header().Set("Set-Cookie", "SID=sid_ok; Path=/")
			w.Header().Set("x_xsrf_token", "login_hdr_tok")
			fmt.Fprint(w, `{"login_need_refresh":true,"sess_token":"stale_json_tok"}`)
		case "vue_userif_data":
			w.Header().Set("x_xsrf_token", "rotated_post_login_tok")
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		case "immediate_write_tag":
			_ = r.ParseForm()
			seenPostToken = r.FormValue("_sessionTOKEN")
			if seenPostToken != "rotated_post_login_tok" {
				fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>-1452</IF_ERRORID><IF_ERRORSTR>expired</IF_ERRORSTR></ajax_response_xml_root>`)
				return
			}
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(t.Context(), "offline-pass"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.PostVueXML(t.Context(), "immediate_write_tag", url.Values{"IF_ACTION": {"Apply"}}); err != nil {
		t.Fatalf("immediate PostVueXML after login_need_refresh failed: %v (token=%q)", err, seenPostToken)
	}
	if seenPostToken != "rotated_post_login_tok" {
		t.Fatalf("seenPostToken = %q, want rotated_post_login_tok", seenPostToken)
	}

	if err := sanitizeRouterError("-1452", "raw"); err == nil || !strings.Contains(err.Error(), "令牌已过期") {
		t.Fatalf("-1452 mapping = %v", err)
	}
	if err := sanitizeRouterError("105", "raw"); err == nil || err.Error() != "原厂接口拒绝请求：错误码 105" {
		t.Fatalf("105 mapping = %v", err)
	}
}
