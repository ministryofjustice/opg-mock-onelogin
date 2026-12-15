package main

import (
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

func TestMain(m *testing.M) {
	randomString = func(_ string, _ int) string {
		return "random"
	}

	now = func() time.Time {
		return time.Date(2020, time.January, 2, 3, 4, 5, 6, time.UTC)
	}

	code := m.Run()
	os.Exit(code)
}

func TestOpenIDConfig(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)

	h := openIDConfig(OpenIdConfig{
		AuthorizationEndpoint: "a",
		Issuer:                "b",
		TokenEndpoint:         "c",
		UserinfoEndpoint:      "d",
		JwksURI:               "e",
		EndSessionEndpoint:    "f",
	})

	err := h(w, r)
	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)

	assert.Nil(t, err)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.JSONEq(t, `{"authorization_endpoint":"a","issuer":"b","token_endpoint":"c","userinfo_endpoint":"d","jwks_uri":"e","end_session_endpoint":"f"}`, string(body))
}

func TestJwks(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)

	h := jwks("my-kid", ecdsa.PublicKey{X: big.NewInt(1), Y: big.NewInt(2)})
	err := h(w, r)
	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)

	assert.Nil(t, err)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.JSONEq(t, `{"keys":[{"kty":"EC","use":"sig","crv":"P-256","kid":"my-kid","x":"AQ","y":"Ag","alg":"ES256"}]}`, string(body))
}

func TestDID(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)

	h := did("my-controller", "my-controller#my-kid", ecdsa.PublicKey{X: big.NewInt(1), Y: big.NewInt(2)})
	err := h(w, r)
	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)

	assert.Nil(t, err)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.JSONEq(t, `{
  "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1"],
  "id": "my-controller",
  "assertionMethod": [{
    "type": "JsonWebKey",
    "id": "my-controller#my-kid",
    "controller": "my-controller",
    "publicKeyJwk": {
      "kty": "EC",
      "crv": "P-256",
      "x": "AQ",
      "y": "Ag",
      "alg": "ES256"
    }
  }]
}`, string(body))
}

func TestToken(t *testing.T) {
	form := url.Values{
		"code": {"my-code"},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	r.Header.Add("Content-Type", "application/x-www-form-urlencoded")

	session := sessionData{user: user{"x", "y", "z"}}
	sessions.Store("my-code", session)

	h := token("my-kid", "my-client", "http://issuer")
	err := h(w, r)
	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)

	var data map[string]string
	json.Unmarshal(body, &data)

	assert.Nil(t, err)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "random", data["access_token"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.Contains(t, data["id_token"], "eyJhbGciOiJFUzI1NiIsImtpZCI6Im15LWtpZCIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwOi8vaXNzdWVyIiwiYXVkIjpbIm15LWNsaWVudCJdLCJleHAiOjE1Nzc5MzQ0MjUsImlhdCI6MTU3NzkzNDI0NSwibm9uY2UiOiIiLCJ2b3QiOiJDbC5DbSJ9.")

	assert.Equal(t, map[string]sessionData{"random": session}, tokens.Snapshot())
	assert.Equal(t, map[string]sessionData{}, sessions.Snapshot())
}

type mockTemplate struct {
	w    io.Writer
	name string
	data any
}

func (m *mockTemplate) Execute(w io.Writer, data any) error {
	m.w = w
	m.data = data
	return nil
}

func TestAuthorize(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)

	template := &mockTemplate{}

	h := authorize(template)
	err := h(w, r)

	assert.Nil(t, err)
	assert.Equal(t, w, template.w)
	assert.Equal(t, authorizeTemplateData{SubDefaultEmail: true}, template.data)
}

func TestAuthorizeWithIdentity(t *testing.T) {
	form := url.Values{
		"vtr":    {`["Cl.Cm.P2"]`},
		"claims": {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null}}`},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/?"+form.Encode(), nil)

	template := &mockTemplate{}

	h := authorize(template)
	err := h(w, r)

	assert.Nil(t, err)
	assert.Equal(t, w, template.w)
	assert.Equal(t, authorizeTemplateData{SubDefaultEmail: true, Identity: true}, template.data)
}

func TestAuthorizeWithReturnCode(t *testing.T) {
	form := url.Values{
		"claims": {`{"userinfo":{"https://vocab.account.gov.uk/v1/returnCode":null}}`},
	}

	templateReturnCodes = true

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/?"+form.Encode(), nil)

	template := &mockTemplate{}

	h := authorize(template)
	err := h(w, r)

	assert.Nil(t, err)
	assert.Equal(t, w, template.w)
	assert.Equal(t, authorizeTemplateData{SubDefaultEmail: true, ReturnCodes: true}, template.data)
}

func TestAuthorizePost(t *testing.T) {
	testcases := map[string]struct {
		form    url.Values
		session sessionData
	}{
		"sign-in": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"subject":      {"email"},
			},
			session: sessionData{
				email: "simulate-delivered@notifications.service.gov.uk",
				nonce: "my-nonce",
				sub:   "urn:fdc:mock-one-login:2023:QMykNslde7HiDDtluNUVQUUnFpbu1ZAKiOr/QZ6sY34=",
			},
		},
		"sign-in with email": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"email":        {"dave@example.com"},
				"subject":      {"email"},
			},
			session: sessionData{
				email: "dave@example.com",
				nonce: "my-nonce",
				sub:   "urn:fdc:mock-one-login:2023:ezQhE1D/Vnlwl04eK5jTGaYBlp50/RqVe8iJuDMtAOs=",
			},
		},
		"sign-in with email and fixed sub": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"email":        {"dave@example.com"},
				"subject":      {"fixed"},
			},
			session: sessionData{
				email: "dave@example.com",
				nonce: "my-nonce",
				sub:   "urn:fdc:mock-one-login:2023:fixed_value",
			},
		},
		"identity - donor": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"vtr":          {`["Cl.Cm.P2"]`},
				"claims":       {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null,"https://vocab.account.gov.uk/v1/address":null}}`},
				"user":         {"donor"},
			},
			session: sessionData{
				email:    "simulate-delivered@notifications.service.gov.uk",
				nonce:    "my-nonce",
				identity: true,
				user: user{
					firstNames:  "Sam",
					lastName:    "Smith",
					dateOfBirth: "2000-01-02",
				},
				address: CredentialAddress{
					UPRN:                     100071428503,
					BuildingNumber:           "1",
					StreetName:               "RICHMOND PLACE",
					DependentAddressLocality: "KINGS HEATH",
					AddressLocality:          "BIRMINGHAM",
					PostalCode:               "B14 7ED",
					AddressCountry:           "GB",
					ValidFrom:                "2021-01-01",
				},
				vtr: `["Cl.Cm.P2"]`,
			},
		},
		"identity - certificate provider": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"vtr":          {`["Cl.Cm.P2"]`},
				"claims":       {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null,"https://vocab.account.gov.uk/v1/address":null}}`},
				"user":         {"certificate-provider"},
			},
			session: sessionData{
				email:    "simulate-delivered@notifications.service.gov.uk",
				nonce:    "my-nonce",
				identity: true,
				user: user{
					firstNames:  "Charlie",
					lastName:    "Cooper",
					dateOfBirth: "1990-01-02",
				},
				address: CredentialAddress{
					UPRN:                     100071428503,
					BuildingNumber:           "2",
					StreetName:               "RICHMOND PLACE",
					DependentAddressLocality: "KINGS HEATH",
					AddressLocality:          "BIRMINGHAM",
					PostalCode:               "B14 7ED",
					AddressCountry:           "GB",
					ValidFrom:                "2021-01-01",
				},
				vtr: `["Cl.Cm.P2"]`,
			},
		},
		"identity - voucher": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"vtr":          {`["Cl.Cm.P2"]`},
				"claims":       {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null,"https://vocab.account.gov.uk/v1/address":null}}`},
				"user":         {"voucher"},
			},
			session: sessionData{
				email:    "simulate-delivered@notifications.service.gov.uk",
				nonce:    "my-nonce",
				identity: true,
				user: user{
					firstNames:  "Vivian",
					lastName:    "Vaughn",
					dateOfBirth: "1995-01-02",
				},
				address: CredentialAddress{
					UPRN:                     100071428503,
					BuildingNumber:           "1",
					StreetName:               "RICHMOND PLACE",
					DependentAddressLocality: "KINGS HEATH",
					AddressLocality:          "BIRMINGHAM",
					PostalCode:               "B14 7ED",
					AddressCountry:           "GB",
					ValidFrom:                "2021-01-01",
				},
				vtr: `["Cl.Cm.P2"]`,
			},
		},
		"custom identity": {
			form: url.Values{
				"redirect_uri":    {"http://localhost:5050/auth/redirect"},
				"state":           {"my-state"},
				"nonce":           {"my-nonce"},
				"vtr":             {`["Cl.Cm.P2"]`},
				"claims":          {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null,"https://vocab.account.gov.uk/v1/address":null}}`},
				"user":            {"custom"},
				"first-names":     {"John"},
				"last-name":       {"Smith"},
				"day":             {"1"},
				"month":           {"2"},
				"year":            {"3"},
				"building-number": {"4"},
				"street-name":     {"5"},
				"line-2":          {"6"},
				"town":            {"7"},
				"post-code":       {"8"},
			},
			session: sessionData{
				email:    "simulate-delivered@notifications.service.gov.uk",
				nonce:    "my-nonce",
				identity: true,
				user: user{
					firstNames:  "John",
					lastName:    "Smith",
					dateOfBirth: "3-02-01",
				},
				address: CredentialAddress{
					UPRN:                     123,
					BuildingNumber:           "4",
					StreetName:               "5",
					DependentAddressLocality: "6",
					AddressLocality:          "7",
					PostalCode:               "8",
					AddressCountry:           "GB",
					ValidFrom:                "2021-01-01",
				},
				vtr: `["Cl.Cm.P2"]`,
			},
		},
		"unsuccessful identity check with return code": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"vtr":          {`["Cl.Cm.P2"]`},
				"claims":       {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null,"https://vocab.account.gov.uk/v1/returnCode":null}}`},
				"user":         {"return-code:X"},
			},
			session: sessionData{
				email:      "simulate-delivered@notifications.service.gov.uk",
				nonce:      "my-nonce",
				identity:   true,
				returnCode: "X",
				vtr:        `["Cl.Cm.P2"]`,
			},
		},
		"identity - low confidence": {
			form: url.Values{
				"redirect_uri": {"http://localhost:5050/auth/redirect"},
				"state":        {"my-state"},
				"nonce":        {"my-nonce"},
				"vtr":          {`["Cl.Cm.P1"]`},
				"claims":       {`{"userinfo":{"https://vocab.account.gov.uk/v1/coreIdentityJWT":null,"https://vocab.account.gov.uk/v1/address":null}}`},
				"user":         {"donor"},
			},
			session: sessionData{
				email:    "simulate-delivered@notifications.service.gov.uk",
				nonce:    "my-nonce",
				identity: true,
				user: user{
					firstNames:  "Sam",
					lastName:    "Smith",
					dateOfBirth: "2000-01-02",
				},
				address: CredentialAddress{
					UPRN:                     100071428503,
					BuildingNumber:           "1",
					StreetName:               "RICHMOND PLACE",
					DependentAddressLocality: "KINGS HEATH",
					AddressLocality:          "BIRMINGHAM",
					PostalCode:               "B14 7ED",
					AddressCountry:           "GB",
					ValidFrom:                "2021-01-01",
				},
				vtr: `["Cl.Cm.P1"]`,
			},
		},
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(tc.form.Encode()))
			r.Header.Add("Content-Type", "application/x-www-form-urlencoded")

			h := authorize(nil)
			err := h(w, r)
			resp := w.Result()

			assert.Nil(t, err)
			assert.Equal(t, http.StatusFound, resp.StatusCode)
			assert.Equal(t, "http://localhost:5050/auth/redirect?code=random&state=my-state", resp.Header.Get("Location"))
			assert.Equal(t, map[string]sessionData{"random": tc.session}, sessions.Snapshot())
		})
	}
}

func TestUserInfo(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add("Authorization", "Bearer my-token")

	tokens.Store("my-token", sessionData{
		sub:   "my-sub",
		email: "my-email",
	})

	h := userInfo()
	err := h(w, r)
	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)

	assert.Nil(t, err)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.JSONEq(t, `{"sub":"my-sub","email":"my-email","email_verified":true,"phone":"01406946277","phone_verified":true,"updated_at":1311280970}`, string(body))
}

func TestUserInfoErrorsWhenNoEmailInToken(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add("Authorization", "Bearer my-token")

	tokens.Store("my-token", sessionData{
		sub:   "my-sub",
		email: "",
	})

	h := userInfo()
	err := h(w, r)

	assert.NotNil(t, err)
}

func TestUserInfoWithIdentity(t *testing.T) {
	testcases := map[string]string{
		`["Cl.Cm.P1"]`: ".eyJpc3MiOiJodHRwczovL2lkZW50aXR5LmFjY291bnQuZ292LnVrLyIsInN1YiI6Im15LXN1YiIsImF1ZCI6WyJ0aGVDbGllbnRJZCJdLCJleHAiOjE1Nzc5MzQ0MjUsIm5iZiI6MTU3NzkzNDI0NSwiaWF0IjoxNTc3OTM0MjQ1LCJ2b3QiOiJQMSIsInZ0bSI6Imh0dHBzOi8vb2lkYy5hY2NvdW50Lmdvdi51ay90cnVzdG1hcmsiLCJ2YyI6eyJjcmVkZW50aWFsU3ViamVjdCI6eyJiaXJ0aERhdGUiOlt7InZhbHVlIjoiMjAwMC0wMS0wMiJ9XSwibmFtZSI6W3sibmFtZVBhcnRzIjpbeyJ0eXBlIjoiR2l2ZW5OYW1lIiwidmFsdWUiOiJTYW0ifSx7InR5cGUiOiJGYW1pbHlOYW1lIiwidmFsdWUiOiJTbWl0aCJ9XSwidmFsaWRGcm9tIjoiMjAwMC0wMS0wMSJ9XX0sInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJWZXJpZmlhYmxlSWRlbnRpdHlDcmVkZW50aWFsIl19fQ.",
		`["Cl.Cm.P2"]`: ".eyJpc3MiOiJodHRwczovL2lkZW50aXR5LmFjY291bnQuZ292LnVrLyIsInN1YiI6Im15LXN1YiIsImF1ZCI6WyJ0aGVDbGllbnRJZCJdLCJleHAiOjE1Nzc5MzQ0MjUsIm5iZiI6MTU3NzkzNDI0NSwiaWF0IjoxNTc3OTM0MjQ1LCJ2b3QiOiJQMiIsInZ0bSI6Imh0dHBzOi8vb2lkYy5hY2NvdW50Lmdvdi51ay90cnVzdG1hcmsiLCJ2YyI6eyJjcmVkZW50aWFsU3ViamVjdCI6eyJiaXJ0aERhdGUiOlt7InZhbHVlIjoiMjAwMC0wMS0wMiJ9XSwibmFtZSI6W3sibmFtZVBhcnRzIjpbeyJ0eXBlIjoiR2l2ZW5OYW1lIiwidmFsdWUiOiJTYW0ifSx7InR5cGUiOiJGYW1pbHlOYW1lIiwidmFsdWUiOiJTbWl0aCJ9XSwidmFsaWRGcm9tIjoiMjAwMC0wMS0wMSJ9XX0sInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJWZXJpZmlhYmxlSWRlbnRpdHlDcmVkZW50aWFsIl19fQ.",
	}

	for vtr, expectedJWT := range testcases {
		t.Run(vtr, func(t *testing.T) {
			w := httptest.NewRecorder()
			r, _ := http.NewRequest(http.MethodGet, "/", nil)
			r.Header.Add("Authorization", "Bearer my-token")

			tokens.Store("my-token", sessionData{
				user:     user{"Sam", "Smith", "2000-01-02"},
				sub:      "my-sub",
				email:    "my-email",
				identity: true,
				address: CredentialAddress{
					BuildingNumber:           "1",
					StreetName:               "2",
					DependentAddressLocality: "3",
					AddressLocality:          "4",
					PostalCode:               "5",
					AddressCountry:           "6",
					ValidFrom:                "7",
					UPRN:                     8,
				},
				vtr: vtr,
			})

			h := userInfo()
			err := h(w, r)
			resp := w.Result()
			body, _ := io.ReadAll(resp.Body)

			var data map[string]any
			json.Unmarshal(body, &data)

			assert.Nil(t, err)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, "my-sub", data["sub"])
			assert.Equal(t, "my-email", data["email"])
			assert.Equal(t, true, data["email_verified"])
			assert.Equal(t, "01406946277", data["phone"])
			assert.Equal(t, true, data["phone_verified"])
			assert.Equal(t, float64(1311280970), data["updated_at"])
			assert.Contains(t, data["https://vocab.account.gov.uk/v1/coreIdentityJWT"], expectedJWT)
			assert.Equal(t, []any{map[string]any{
				"uprn": float64(8), "buildingNumber": "1", "streetName": "2", "dependentAddressLocality": "3", "addressLocality": "4", "postalCode": "5", "addressCountry": "6", "validFrom": "7",
			}}, data["https://vocab.account.gov.uk/v1/address"],
			)
		})
	}
}

func TestUserInfoWithUnexpectedVTR(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add("Authorization", "Bearer my-token")

	tokens.Store("my-token", sessionData{
		user:     user{"Sam", "Smith", "2000-01-02"},
		sub:      "my-sub",
		email:    "my-email",
		identity: true,
		vtr:      "not-expected",
	})

	h := userInfo()
	err := h(w, r)

	assert.Error(t, err)
}

func TestUserInfoWithIdentityUnsuccessfulIdentityCheckWithReturnCode(t *testing.T) {
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add("Authorization", "Bearer my-token")

	tokens.Store("my-token", sessionData{
		sub:        "my-sub",
		email:      "my-email",
		identity:   true,
		returnCode: "X",
	})

	h := userInfo()
	err := h(w, r)
	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)

	var data map[string]any
	json.Unmarshal(body, &data)

	assert.Nil(t, err)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "my-sub", data["sub"])
	assert.Equal(t, "my-email", data["email"])
	assert.Equal(t, true, data["email_verified"])
	assert.Equal(t, "01406946277", data["phone"])
	assert.Equal(t, true, data["phone_verified"])
	assert.Equal(t, float64(1311280970), data["updated_at"])
	assert.Contains(t,
		data["https://vocab.account.gov.uk/v1/returnCode"],
		map[string]any{"code": "X"},
	)
}

func TestLogout(t *testing.T) {
	form := url.Values{
		"id_token_hint":            {"testtoken"},
		"post_logout_redirect_uri": {"http://somewhere"},
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/?"+form.Encode(), nil)

	h := logout()
	err := h(w, r)
	resp := w.Result()

	assert.Nil(t, err)
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, "http://somewhere", resp.Header.Get("Location"))
}

func TestCredentialTrustLevel(t *testing.T) {
	testcases := map[string]struct {
		vtr string
		vot string
	}{
		"no vtr requested":           {vtr: "", vot: "Cl.Cm"},
		"medium authentication":      {vtr: `["Cl.Cm"]`, vot: "Cl.Cm"},
		"low authentication":         {vtr: `["Cl"]`, vot: "Cl"},
		"medium identity confidence": {vtr: `["Cl.Cm.P2"]`, vot: "Cl.Cm"},
		"low identity confidence":    {vtr: `["Cl.Cm.P1"]`, vot: "Cl.Cm"},
		"not a JSON list of vectors": {vtr: "Cl.Cm", vot: ""},
		"empty list of vectors":      {vtr: "[]", vot: ""},
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.vot, credentialTrustLevel(tc.vtr))
		})
	}
}

func signRequestObject(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()

	// The mock does not verify the signature, so any key will do.
	requestObject, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("test-key"))
	if err != nil {
		t.Fatal(err)
	}

	return requestObject
}

func validRequestObjectClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":                   "theClientId",
		"client_id":             "theClientId",
		"aud":                   "http://localhost:8080/authorize",
		"exp":                   now().Add(5 * time.Minute).Unix(),
		"response_type":         "code",
		"scope":                 "openid email",
		"redirect_uri":          "http://localhost:5050/auth/redirect",
		"state":                 "jar-state",
		"nonce":                 "jar-nonce",
		"vtr":                   []string{"Cl.Cm"},
		"code_challenge":        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		"code_challenge_method": "S256",
	}
}

func TestAuthorizePostWithRequestObject(t *testing.T) {
	query := url.Values{
		"response_type": {"code"},
		"scope":         {"openid email"},
		"client_id":     {"theClientId"},
		"request":       {signRequestObject(t, validRequestObjectClaims())},
	}
	form := url.Values{"subject": {"fixed"}, "email": {"dave@example.com"}}

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/authorize?"+query.Encode(), strings.NewReader(form.Encode()))
	r.Header.Add("Content-Type", "application/x-www-form-urlencoded")

	err := authorize(nil)(w, r)
	resp := w.Result()

	assert.Nil(t, err)
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, "http://localhost:5050/auth/redirect?code=random&state=jar-state", resp.Header.Get("Location"))
	assert.Equal(t, sessionData{
		email:         "dave@example.com",
		nonce:         "jar-nonce",
		sub:           "urn:fdc:mock-one-login:2023:fixed_value",
		vtr:           `["Cl.Cm"]`,
		codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
	}, sessions.Load("random"))

	sessions.Delete("random")
}

func TestAuthorizeRejectsAnInvalidRequestObject(t *testing.T) {
	testcases := map[string]func(jwt.MapClaims){
		"wrong client":         func(c jwt.MapClaims) { c["iss"] = "someone-else" },
		"missing exp":          func(c jwt.MapClaims) { delete(c, "exp") },
		"expired":              func(c jwt.MapClaims) { c["exp"] = now().Add(-time.Minute).Unix() },
		"plain pkce challenge": func(c jwt.MapClaims) { c["code_challenge_method"] = "plain" },
	}

	for name, change := range testcases {
		t.Run(name, func(t *testing.T) {
			claims := validRequestObjectClaims()
			change(claims)

			query := url.Values{"request": {signRequestObject(t, claims)}}

			w := httptest.NewRecorder()
			r, _ := http.NewRequest(http.MethodPost, "/authorize?"+query.Encode(), strings.NewReader(url.Values{"subject": {"fixed"}}.Encode()))
			r.Header.Add("Content-Type", "application/x-www-form-urlencoded")

			assert.NotNil(t, authorize(nil)(w, r))
		})
	}
}

func TestTokenVotIsTheCredentialTrustLevelOfTheRequestedVtr(t *testing.T) {
	sessions.Store("identity-code", sessionData{vtr: `["Cl.Cm.P2"]`})

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"code": {"identity-code"}}.Encode()))
	r.Header.Add("Content-Type", "application/x-www-form-urlencoded")

	err := token("my-kid", "my-client", "http://issuer")(w, r)
	assert.Nil(t, err)

	var response TokenResponse
	assert.Nil(t, json.NewDecoder(w.Result().Body).Decode(&response))

	claims := JWTIdToken{}
	_, _, err = jwt.NewParser().ParseUnverified(response.IDToken, &claims)
	assert.Nil(t, err)
	assert.Equal(t, "Cl.Cm", claims.VectorOfTrust)

	tokens.Delete("random")
}

func TestTokenWithPKCE(t *testing.T) {
	// The code_verifier and code_challenge pair from RFC 7636 appendix B.
	const codeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	testcases := map[string]struct {
		codeVerifier string
		status       int
	}{
		"matching verifier": {codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", status: http.StatusOK},
		"wrong verifier":    {codeVerifier: "not-the-verifier", status: http.StatusBadRequest},
		"missing verifier":  {codeVerifier: "", status: http.StatusBadRequest},
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			sessions.Store("pkce-code", sessionData{codeChallenge: codeChallenge})

			form := url.Values{"code": {"pkce-code"}, "code_verifier": {tc.codeVerifier}}

			w := httptest.NewRecorder()
			r, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
			r.Header.Add("Content-Type", "application/x-www-form-urlencoded")

			err := token("my-kid", "my-client", "http://issuer")(w, r)

			assert.Nil(t, err)
			assert.Equal(t, tc.status, w.Result().StatusCode)

			sessions.Delete("pkce-code")
			tokens.Delete("random")
		})
	}
}
