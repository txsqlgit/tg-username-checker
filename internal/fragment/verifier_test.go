package fragment

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k3bit/tg-username-checker/internal/model"
)

func TestVerifier_NonRetryableTypedFlags(t *testing.T) {
	t.Run("banned_stage1_is_non_retryable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<div class="tm-section-header-status tm-status-banned">BANNED</div>`))
		}))
		defer srv.Close()

		v := NewVerifier(VerifierConfig{FragmentBaseURL: srv.URL})
		res := v.Check(context.Background(), srv.Client(), nil, "bannedname1", false)
		if res.Status != model.StatusBlocked || !res.NonRetryable {
			t.Fatalf("expected BLOCKED + NonRetryable=true, got %+v", res)
		}
	})

	t.Run("http_403_and_cf_remain_retryable", func(t *testing.T) {
		srv403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv403.Close()

		v := NewVerifier(VerifierConfig{FragmentBaseURL: srv403.URL})
		res := v.Check(context.Background(), srv403.Client(), nil, "someuser1", false)
		if res.Status != model.StatusBlocked || res.NonRetryable {
			t.Fatalf("expected BLOCKED + NonRetryable=false for HTTP 403, got %+v", res)
		}

		srvCF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<html><title>Just a moment...</title></html>`))
		}))
		defer srvCF.Close()

		vCF := NewVerifier(VerifierConfig{FragmentBaseURL: srvCF.URL})
		resCF := vCF.Check(context.Background(), srvCF.Client(), nil, "someuser1", false)
		if resCF.Status != model.StatusBlocked || resCF.NonRetryable {
			t.Fatalf("expected BLOCKED + NonRetryable=false for CF challenge, got %+v", resCF)
		}
	})

	t.Run("stage6_stage7_oracle_and_reserved_non_retryable", func(t *testing.T) {
		fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/stars/buy":
				http.SetCookie(w, &http.Cookie{Name: "stel_ssid", Value: "testssid123456"})
				_, _ = w.Write([]byte(`<script>ajInit({"apiUrl":"\/api?hash=abcdef1234567890"});</script>`))
			case "/api":
				_ = r.ParseForm()
				method := r.FormValue("method")
				user := r.FormValue("username")
				switch method {
				case "searchStarsRecipient":
					_, _ = w.Write([]byte(`{"error":"No Telegram users found."}`))
				case "getOwnersHistory":
					if user == "sliceblock" {
						_, _ = w.Write([]byte(`{"error":"Auction invalid"}`))
						return
					}
					_, _ = w.Write([]byte(`{"error":"Auction not found"}`))
				case "initOfferRequest":
					if user == "cloudblock" {
						_, _ = w.Write([]byte(`{"error":"Username invalid"}`))
						return
					}
					_, _ = w.Write([]byte(`{"error":"You can&#39;t make an offer for this username"}`))
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			default:
				_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-unavail">Unavailable</span>`))
			}
		}))
		defer fragSrv.Close()

		tmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/s/") {
				target := strings.TrimPrefix(r.URL.Path, "/s/")
				http.Redirect(w, r, "/"+target, http.StatusFound)
				return
			}
			_, _ = w.Write([]byte(`<meta name="robots" content="noindex, nofollow"><i class="tgme_icon_user"></i><div class="tgme_page_description">If you have Telegram, you can contact @x</div>`))
		}))
		defer tmeSrv.Close()

		nftSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer nftSrv.Close()

		v := NewVerifier(VerifierConfig{
			FragmentBaseURL: fragSrv.URL,
			TmeBaseURL:      tmeSrv.URL,
			NFTBaseURL:      nftSrv.URL,
			PeerBaseURL:     fragSrv.URL,
		})
		client := &http.Client{Timeout: 5 * time.Second}

		r6 := v.Check(context.Background(), client, &PeerSession{}, "sliceblock", false)
		if r6.Status != model.StatusBlocked || !r6.NonRetryable || !IsFragmentOracleBlockedDetails(r6.Details) {
			t.Fatalf("Stage 6 oracle unexpected: %+v", r6)
		}

		r7 := v.Check(context.Background(), client, &PeerSession{}, "cloudblock", false)
		if r7.Status != model.StatusBlocked || !r7.NonRetryable || !IsFragmentOracleBlockedDetails(r7.Details) {
			t.Fatalf("Stage 7 oracle unexpected: %+v", r7)
		}

		rRes := v.Check(context.Background(), client, &PeerSession{}, "admin", false)
		if rRes.Status != model.StatusBlocked || !rRes.NonRetryable || !IsTelegramReservedDetails(rRes.Details) {
			t.Fatalf("Reserved handle unexpected: %+v", rRes)
		}

		rFree := v.Check(context.Background(), client, &PeerSession{}, "trulyfree99", false)
		if rFree.Status != model.StatusAvailable || rFree.NonRetryable {
			t.Fatalf("Available handle unexpected: %+v", rFree)
		}
	})
}

func TestVerifier_SetTmeBaseURL(t *testing.T) {
	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-unavail">Unavailable</span>`))
	}))
	defer fragSrv.Close()

	tmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<div class="tgme_page_title">Active User</div>`))
	}))
	defer tmeSrv.Close()

	v := NewVerifier(VerifierConfig{FragmentBaseURL: fragSrv.URL})
	res1 := v.Check(context.Background(), fragSrv.Client(), nil, "maybeuser1", false)
	if res1.Status != model.StatusAvailable {
		t.Fatalf("expected AVAILABLE without tmeURL, got %+v", res1)
	}

	v.SetTmeBaseURL(tmeSrv.URL + "/")
	res2 := v.Check(context.Background(), fragSrv.Client(), nil, "maybeuser1", false)
	if res2.Status != model.StatusTaken {
		t.Fatalf("expected TAKEN after SetTmeBaseURL, got %+v", res2)
	}
}
