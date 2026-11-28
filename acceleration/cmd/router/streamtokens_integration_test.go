//go:build integration

package main

import (
	"encoding/binary"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/GetStream/Vision-Agents/acceleration/internal/appkeys/appkeystest"
	"github.com/GetStream/Vision-Agents/acceleration/internal/auth"
	"github.com/GetStream/Vision-Agents/acceleration/internal/config"
	"github.com/GetStream/Vision-Agents/acceleration/internal/conversation/chattest"
	"github.com/GetStream/Vision-Agents/acceleration/internal/store"
	"github.com/GetStream/Vision-Agents/acceleration/internal/streamapp"
)

// forwardedToken is a server token the gateway would forward for an app, lasting a day.
func forwardedToken() (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": time.Now().Add(24 * time.Hour).Unix()}).
		SignedString([]byte("the-apps-own-secret"))
}

// tokenRowAAD is what streamapp binds an app's token to: its purpose, customer, app and key, each
// prefixed with its length. It is written out here, so a change that tokens already sealed cannot
// follow fails here.
func tokenRowAAD(customer string, app int64, apiKey string) []byte {
	var aad []byte
	for _, part := range []string{"accelerate:stream-app-token:v1", customer, strconv.FormatInt(app, 10), apiKey} {
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(part)))
		aad = append(aad, part...)
	}
	return aad
}

// TestStreamAppsActsWithATokenUnderTheAppsDataKey: the stream-apps commands build their Stream
// clients with data keys of their own. Without them a token sealed under an app's data key does
// not open, and the command cannot act in that app.
func (s *StreamAppsCLISuite) TestStreamAppsActsWithATokenUnderTheAppsDataKey() {
	fake := serveFakeCloudKMS(s.T())
	settings := s.settings
	settings.Auth.AppKeysKMSKey = testKMSKey
	app := 1_000_000_000 + rand.Int64N(8_000_000_000)
	customer := streamapp.CustomerOf(app)
	token, err := forwardedToken()
	s.Require().NoError(err)
	key := appkeystest.AddKey(s.T(), s.store, fake.kms.KMS, customer, 1)
	sealed := appkeystest.Seal(s.T(), key, []byte(token),
		appkeystest.RecordAAD("stream_app_token", customer, tokenRowAAD(customer, app, "forwarded-key")))
	_, err = s.store.StreamAppTokens.Keep(s.ctx, &store.StreamAppToken{StreamAppPK: app, CustomerID: customer,
		APIKey: "forwarded-key", Sealed: sealed, DataKeyVersion: new(1), ExpiresAt: time.Now().Add(24 * time.Hour)})
	s.Require().NoError(err)

	var acted string
	err = withStored(s.ctx, settings, slog.New(slog.DiscardHandler), func(clients *streamapp.Clients, _ *store.Store) error {
		bound, err := clients.For(s.ctx, customer)
		acted = bound.Identity.Token.Reveal()
		return err
	})

	s.Require().NoError(err)
	s.Equal(token, acted)
}

// TestARunningRouterKeepsAForwardedTokenUnderTheAppsDataKey: run() hands the data keys to the
// Stream clients. With sealing on, the token the gateway forwards with a request is kept under
// the app's data key. Clients without the data keys would keep it under the router's key.
func (s *RouterStartSuite) TestARunningRouterKeepsAForwardedTokenUnderTheAppsDataKey() {
	stream := chattest.NewServer(s.T())
	stream.SetAppFor("deploy-key", chattest.App{ID: 1})
	settings := s.settings
	settings.Addr = freeAddress(s.T())
	settings.Auth.Mode, settings.Auth.ProxyDeclaresKind = string(auth.Proxy), true
	settings.Limits.Mode = config.LimitsOff
	settings.Stream = config.Stream{APIKey: "deploy-key", APISecret: "deploy-secret", BaseURL: stream.URL,
		Tenancy: config.TenancyApp, AppID: 1, MintURL: "http://gateway-internal:8082", MintToken: "the-routers-bearer"}
	setDevKEK(s.T(), "stream tokens wiring key")
	serveFakeCloudKMS(s.T())
	settings.Auth.AppKeysKMSKey, settings.Auth.AppKeysSeal = testKMSKey, true
	s.start(settings)
	app := 1_000_000_000 + rand.Int64N(8_000_000_000)
	token, err := forwardedToken()
	s.Require().NoError(err)

	request, err := http.NewRequest(http.MethodGet, "http://"+settings.Addr+"/v1/agents/skills", nil)
	s.Require().NoError(err)
	request.Header.Set(auth.AppHeader, streamapp.CustomerOf(app))
	request.Header.Set(auth.AuthTypeHeader, auth.AuthTypeServer)
	request.Header.Set(auth.ServerTokenHeader, token)
	request.Header.Set(auth.ServerTokenKeyHeader, "forwarded-key")
	response, err := http.DefaultClient.Do(request)
	s.Require().NoError(err)
	s.Require().NoError(response.Body.Close())

	kept, err := s.db.StreamAppTokens.Get(s.ctx, app)
	s.Require().NoError(err)
	s.Equal(new(1), kept.DataKeyVersion, "the token is kept under the app's data key")
	s.Zero(kept.KEKVersion)
}
