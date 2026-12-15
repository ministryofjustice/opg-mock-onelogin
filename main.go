package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

var (
	clientID       = envGet("CLIENT_ID", "theClientId")
	internalURL    = envGet("INTERNAL_URL", "http://mock-onelogin:8080")
	port           = envGet("PORT", "8080")
	publicURL      = envGet("PUBLIC_URL", "http://localhost:8080")
	redirectURLs   = strings.Split(envGet("REDIRECT_URL", "http://localhost:5050/auth/redirect"), ",")
	templateHeader = os.Getenv("TEMPLATE_HEADER") == "1"
	// templateSub will allow the user to select how to choose the sub: fixed,
	// random or email based.
	templateSub = os.Getenv("TEMPLATE_SUB") == "1"
	// templateOnlySub will show the user a single field to enter a sub.
	templateOnlySub     = os.Getenv("TEMPLATE_SUB") == "2"
	templateSubDefault  = os.Getenv("TEMPLATE_SUB_DEFAULT")
	templateEmail       = os.Getenv("TEMPLATE_EMAIL")
	templateReturnCodes = os.Getenv("TEMPLATE_RETURN_CODES") == "1"

	tokenSigningKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tokenSigningKid    = randomString("kid-", 8)

	controllerID       = randomString("controller-", 8)
	identityKID        = randomString(controllerID+"#kid-", 8)
	privateKeyBytes, _ = base64.StdEncoding.DecodeString("LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1IY0NBUUVFSVBheDJBYW92aXlQWDF3cndmS2FWckxEOHdQbkpJcUlicTMzZm8rWHdBZDdvQW9HQ0NxR1NNNDkKQXdFSG9VUURRZ0FFSlEyVmtpZWtzNW9rSTIxY1Jma0FhOXVxN0t4TTZtMmpaWUJ4cHJsVVdCWkNFZnhxMjdwVQp0Qzd5aXplVlRiZUVqUnlJaStYalhPQjFBbDhPbHFtaXJnPT0KLS0tLS1FTkQgRUMgUFJJVkFURSBLRVktLS0tLQo=")
	privateKey, _      = jwt.ParseECPrivateKeyFromPEM(privateKeyBytes)

	randomString = func(prefix string, length int) string {
		return prefix + stringWithCharset(length, charset)
	}
	now = time.Now

	sessions = &store{}
	tokens   = &store{}
)

// store is a concurrency-safe map of string to sessionData.
type store struct{ m sync.Map }

func (s *store) Store(key string, v sessionData) { s.m.Store(key, v) }

func (s *store) Load(key string) sessionData {
	v, _ := s.m.Load(key)
	sd, _ := v.(sessionData)
	return sd
}

func (s *store) LoadAndDelete(key string) sessionData {
	v, _ := s.m.LoadAndDelete(key)
	sd, _ := v.(sessionData)
	return sd
}

func (s *store) Delete(key string) { s.m.Delete(key) }

func (s *store) Snapshot() map[string]sessionData {
	out := map[string]sessionData{}
	s.m.Range(func(k, v any) bool {
		out[k.(string)] = v.(sessionData)
		return true
	})
	return out
}

type Handler func(w http.ResponseWriter, r *http.Request) error

type user struct {
	firstNames, lastName, dateOfBirth string
}

type sessionData struct {
	// email to use for the session
	email string
	// nonce to respond with
	nonce string
	// sub to use for the session
	sub string
	// user selected from identity options
	user user
	// identity is true when using the identity flow
	identity bool
	// returnCode to respond with (for failure to ID)
	returnCode string
	// address associated with the user
	address CredentialAddress
	// vtr defines which vector of trust should be returned with an identity
	vtr string
	// codeChallenge is the PKCE challenge the /token request's code_verifier must match
	codeChallenge string
}

type OpenIdConfig struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	Issuer                string `json:"issuer"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JwksURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
}

type JWTIdToken struct {
	jwt.RegisteredClaims

	Nonce         string `json:"nonce"`
	VectorOfTrust string `json:"vot"`
}

type UserInfoResponse struct {
	Sub             string              `json:"sub"`
	Email           string              `json:"email"`
	EmailVerified   bool                `json:"email_verified"`
	Phone           string              `json:"phone"`
	PhoneVerified   bool                `json:"phone_verified"`
	UpdatedAt       int                 `json:"updated_at"`
	CoreIdentityJWT string              `json:"https://vocab.account.gov.uk/v1/coreIdentityJWT,omitempty"`
	ReturnCode      []ReturnCodeInfo    `json:"https://vocab.account.gov.uk/v1/returnCode,omitempty"`
	Addresses       []CredentialAddress `json:"https://vocab.account.gov.uk/v1/address,omitempty"`
}

type CredentialAddress struct {
	UPRN                           int    `json:"uprn,omitempty"`
	SubBuildingName                string `json:"subBuildingName,omitempty"`
	BuildingName                   string `json:"buildingName,omitempty"`
	BuildingNumber                 string `json:"buildingNumber,omitempty"`
	DependentStreetName            string `json:"dependentStreetName,omitempty"`
	StreetName                     string `json:"streetName,omitempty"`
	DoubleDependentAddressLocality string `json:"doubleDependentAddressLocality,omitempty"`
	DependentAddressLocality       string `json:"dependentAddressLocality,omitempty"`
	AddressLocality                string `json:"addressLocality,omitempty"`
	PostalCode                     string `json:"postalCode,omitempty"`
	AddressCountry                 string `json:"addressCountry,omitempty"`
	ValidFrom                      string `json:"validFrom,omitempty"`
	ValidUntil                     string `json:"validUntil,omitempty"`
}

type ReturnCodeInfo struct {
	Code string `json:"code"`
}

type JWTCoreIdentity struct {
	jwt.RegisteredClaims

	VectorOfTrust        string         `json:"vot,omitempty"`
	VectorTrustMark      string         `json:"vtm,omitempty"`
	VerifiableCredential map[string]any `json:"vc,omitempty"`
}

func stringWithCharset(length int, charset string) string {
	bytes := make([]byte, length)
	_, err := rand.Read(bytes)
	if err != nil {
		panic(err)
	}
	for i, b := range bytes {
		bytes[i] = charset[b%byte(len(charset))]
	}
	return string(bytes)
}

func credentialTrustLevel(vtr string) string {
	if vtr == "" {
		return "Cl.Cm"
	}

	var vectors []string
	if err := json.Unmarshal([]byte(vtr), &vectors); err != nil || len(vectors) == 0 {
		return ""
	}

	level, _, _ := strings.Cut(vectors[0], ".P")
	return level
}

func createSignedToken(kid, nonce, sub, vot, clientId, issuer string) (string, error) {
	t := jwt.New(jwt.SigningMethodES256)

	t.Header["kid"] = kid

	t.Claims = JWTIdToken{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   sub,
			Audience:  []string{clientId},
			ExpiresAt: jwt.NewNumericDate(now().Add(time.Minute * 3)),
			IssuedAt:  jwt.NewNumericDate(now()),
		},
		Nonce:         nonce,
		VectorOfTrust: vot,
	}

	return t.SignedString(tokenSigningKey)
}

func openIDConfig(c OpenIdConfig) Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(c)
	}
}

func jwks(kid string, publicKey ecdsa.PublicKey) Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]interface{}{
				{
					"kty": "EC",
					"use": "sig",
					"crv": "P-256",
					"kid": kid,
					"x":   base64.RawURLEncoding.EncodeToString(publicKey.X.Bytes()),
					"y":   base64.RawURLEncoding.EncodeToString(publicKey.Y.Bytes()),
					"alg": "ES256",
				},
			},
		})
	}
}

func did(cid, kid string, publicKey ecdsa.PublicKey) Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=60, private")

		return json.NewEncoder(w).Encode(map[string]any{
			"@context": []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1"},
			"id":       cid,
			"assertionMethod": []map[string]any{
				{
					"type":       "JsonWebKey",
					"id":         kid,
					"controller": cid,
					"publicKeyJwk": map[string]any{
						"kty": "EC",
						"crv": "P-256",
						"x":   base64.RawURLEncoding.EncodeToString(publicKey.X.Bytes()),
						"y":   base64.RawURLEncoding.EncodeToString(publicKey.Y.Bytes()),
						"alg": "ES256",
					},
				},
			},
		})
	}
}

type authorizeParams struct {
	redirectURI   string
	state         string
	nonce         string
	vtr           string
	claims        string
	codeChallenge string
}

func readAuthorizeParams(r *http.Request) (authorizeParams, error) {
	var params authorizeParams

	if requestObject := r.FormValue("request"); requestObject != "" {
		claims, err := parseRequestObject(requestObject)
		if err != nil {
			return authorizeParams{}, err
		}

		params = authorizeParams{
			redirectURI:   stringClaim(claims, "redirect_uri"),
			state:         stringClaim(claims, "state"),
			nonce:         stringClaim(claims, "nonce"),
			vtr:           jsonClaim(claims, "vtr"),
			claims:        jsonClaim(claims, "claims"),
			codeChallenge: stringClaim(claims, "code_challenge"),
		}

		if params.codeChallenge != "" && stringClaim(claims, "code_challenge_method") != "S256" {
			return authorizeParams{}, fmt.Errorf("code_challenge_method must be S256")
		}

		return params, nil
	}

	params = authorizeParams{
		redirectURI:   r.FormValue("redirect_uri"),
		state:         r.FormValue("state"),
		nonce:         r.FormValue("nonce"),
		vtr:           r.FormValue("vtr"),
		claims:        r.FormValue("claims"),
		codeChallenge: r.FormValue("code_challenge"),
	}

	if params.codeChallenge != "" && r.FormValue("code_challenge_method") != "S256" {
		return authorizeParams{}, fmt.Errorf("code_challenge_method must be S256")
	}

	return params, nil
}

func parseRequestObject(requestObject string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(requestObject, claims); err != nil {
		return nil, fmt.Errorf("request object could not be parsed: %w", err)
	}

	if stringClaim(claims, "client_id") != clientID {
		return nil, fmt.Errorf("request object iss and client_id must be %s", clientID)
	}

	v := jwt.NewValidator(
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(clientID),
		jwt.WithTimeFunc(now),
	)

	if err := v.Validate(claims); err != nil {
		return nil, fmt.Errorf(err.Error())
	}

	return claims, nil
}

func stringClaim(claims jwt.MapClaims, name string) string {
	value, _ := claims[name].(string)
	return value
}

func jsonClaim(claims jwt.MapClaims, name string) string {
	value, ok := claims[name]
	if !ok || value == nil {
		return ""
	}

	if text, ok := value.(string); ok {
		return text
	}

	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}

	return string(data)
}

// verifyCodeVerifier checks a PKCE code_verifier against the S256 code_challenge.
func verifyCodeVerifier(codeVerifier, codeChallenge string) bool {
	sum := sha256.Sum256([]byte(codeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]) == codeChallenge
}

type authorizeTemplateData struct {
	Identity         bool
	Header           bool
	Sub              bool
	SubDefaultFixed  bool
	SubDefaultRandom bool
	SubDefaultEmail  bool
	OnlySub          bool
	Email            string
	ReturnCodes      bool
}

func authorize(tmpl interface {
	Execute(io.Writer, any) error
}) Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		returnIdentity := false
		useReturnCodes := false
		returnAddress := false

		params, err := readAuthorizeParams(r)
		if err != nil {
			return err
		}

		if params.claims != "" {
			var claims struct {
				UserInfo map[string]any `json:"userinfo"`
			}

			if err := json.Unmarshal([]byte(params.claims), &claims); err != nil {
				return fmt.Errorf("claims could not be unmarshalled")
			}

			if _, ok := claims.UserInfo["https://vocab.account.gov.uk/v1/coreIdentityJWT"]; ok {
				returnIdentity = params.vtr == `["Cl.Cm.P2"]` || params.vtr == `["Cl.Cm.P1"]`
			}

			if _, ok := claims.UserInfo["https://vocab.account.gov.uk/v1/returnCode"]; ok {
				useReturnCodes = true
			}

			if _, ok := claims.UserInfo["https://vocab.account.gov.uk/v1/address"]; ok {
				returnAddress = true
			}
		}

		if r.Method == http.MethodGet {
			return tmpl.Execute(w, authorizeTemplateData{
				Identity:         returnIdentity,
				Header:           templateHeader,
				Sub:              templateSub,
				SubDefaultFixed:  templateSubDefault == "fixed",
				SubDefaultRandom: templateSubDefault == "random",
				SubDefaultEmail:  templateSubDefault == "email" || templateSubDefault == "manual" || templateSubDefault == "",
				OnlySub:          templateOnlySub,
				Email:            templateEmail,
				ReturnCodes:      templateReturnCodes && useReturnCodes,
			})
		}

		redirectUri := params.redirectURI
		if redirectUri == "" {
			return fmt.Errorf("required query param 'redirect_uri' missing from request")
		}

		validReturnUrl := slices.ContainsFunc(redirectURLs, func(u string) bool { return redirectUri == strings.TrimSpace(u) })

		if !validReturnUrl {
			return fmt.Errorf("redirect_uri does not match any pre-defined redirect URL (in RL this is set with GDS at a service level). Got %s, want one of [%s]", redirectUri, strings.Join(redirectURLs, ", "))
		}

		u, parseErr := url.Parse(redirectUri)
		if parseErr != nil {
			return fmt.Errorf("error parsing redirect_uri: %w", parseErr)
		}

		q := u.Query()

		code := randomString("code-", 10)
		q.Set("code", code)
		q.Set("state", params.state)

		email := r.FormValue("email")
		if email == "" {
			email = "simulate-delivered@notifications.service.gov.uk"
		}

		var sub string
		switch r.FormValue("subject") {
		case "email":
			h := sha256.New()
			h.Write([]byte(email))
			encodedEmail := base64.StdEncoding.EncodeToString(h.Sum(nil))
			sub = "urn:fdc:mock-one-login:2023:" + encodedEmail
		case "fixed":
			sub = "urn:fdc:mock-one-login:2023:fixed_value"
		case "random":
			sub = randomString("urn:fdc:mock-one-login:2023:", 20)
		case "provided":
			h := sha256.New()
			h.Write([]byte(r.FormValue("provided")))
			sub = "urn:fdc:mock-one-login:2023:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
		default:
			if !returnIdentity {
				return fmt.Errorf("subject must be selected")
			}
		}

		returnCode := ""
		if useReturnCodes {
			_, returnCode, _ = strings.Cut(r.FormValue("user"), "return-code:")
		}

		user, a := userDetails(r.PostForm)

		address := CredentialAddress{}
		if returnAddress {
			address = a
		}

		sessions.Store(code, sessionData{
			email:         email,
			nonce:         params.nonce,
			user:          user,
			sub:           sub,
			identity:      returnIdentity,
			returnCode:    returnCode,
			address:       address,
			vtr:           params.vtr,
			codeChallenge: params.codeChallenge,
		})

		u.RawQuery = q.Encode()

		http.Redirect(w, r, u.String(), http.StatusFound)
		return nil
	}
}

func token(kid, clientId, issuer string) Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		code := r.PostFormValue("code")
		accessToken := randomString("token-", 10)

		session := sessions.LoadAndDelete(code)

		if session.codeChallenge != "" && !verifyCodeVerifier(r.PostFormValue("code_verifier"), session.codeChallenge) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			return json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_grant",
				"error_description": "code_verifier does not match the code_challenge",
			})
		}

		tokens.Store(accessToken, session)

		t, err := createSignedToken(kid, session.nonce, session.sub, credentialTrustLevel(session.vtr), clientId, issuer)
		if err != nil {
			return fmt.Errorf("error creating jwt: %w", err)
		}

		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(TokenResponse{
			AccessToken: accessToken,
			TokenType:   "Bearer",
			IDToken:     t,
		})
	}
}

func userInfo() Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		token := tokens.Load(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if token.email == "" {
			return errors.New("email missing from token")
		}

		//hard coded values need to pull out
		userInfo := UserInfoResponse{
			Sub:           token.sub,
			Email:         token.email,
			EmailVerified: true,
			Phone:         "01406946277",
			PhoneVerified: true,
			UpdatedAt:     1311280970,
		}

		if token.identity {
			if token.returnCode != "" {
				userInfo.ReturnCode = append(userInfo.ReturnCode, ReturnCodeInfo{Code: token.returnCode})
			} else {
				var vtr string
				switch token.vtr {
				case `["Cl.Cm.P1"]`:
					vtr = "P1"
				case `["Cl.Cm.P2"]`:
					vtr = "P2"
				default:
					return fmt.Errorf("unexpected vtr requested: %s", token.vtr)
				}

				claims := JWTCoreIdentity{
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    "https://identity.account.gov.uk/", // production identity url
						Subject:   token.sub,
						Audience:  []string{clientID},
						ExpiresAt: jwt.NewNumericDate(now().Add(time.Minute * 3)),
						IssuedAt:  jwt.NewNumericDate(now()),
						NotBefore: jwt.NewNumericDate(now()),
					},
					VectorOfTrust:   vtr,
					VectorTrustMark: "https://oidc.account.gov.uk/trustmark", // production trustmark url
					VerifiableCredential: map[string]any{
						"type": []string{
							"VerifiableCredential",
							"VerifiableIdentityCredential",
						},
						"credentialSubject": map[string]any{
							"name": []map[string]any{
								{
									"validFrom": "2000-01-01",
									"nameParts": []map[string]any{
										{"type": "GivenName", "value": token.user.firstNames},
										{"type": "FamilyName", "value": token.user.lastName},
									},
								},
							},
							"birthDate": []map[string]any{
								{
									"value": token.user.dateOfBirth,
								},
							},
						},
					},
				}

				userInfo.Addresses = append(userInfo.Addresses, token.address)
				token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
				token.Header["kid"] = identityKID
				userInfo.CoreIdentityJWT, _ = token.SignedString(privateKey)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(userInfo)
	}
}

func logout() Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		idToken := r.FormValue("id_token_hint")
		postLogoutRedirectUri := r.FormValue("post_logout_redirect_uri")

		if idToken == "" && postLogoutRedirectUri != "" {
			return fmt.Errorf("query param 'post_logout_redirect_uri' specified when token param was not")
		}

		// default behaviour according to docs.
		if postLogoutRedirectUri == "" {
			http.Redirect(w, r, "https://signin.account.gov.uk/signed-out", http.StatusFound)
		}

		u, parseErr := url.Parse(postLogoutRedirectUri)
		if parseErr != nil {
			return fmt.Errorf("error parsing redirect_uri: %w", parseErr)
		}

		http.Redirect(w, r, u.String(), http.StatusFound)
		return nil
	}
}

func main() {
	logger := slog.New(slog.
		NewJSONHandler(os.Stdout, nil).
		WithAttrs([]slog.Attr{slog.String("service_name", "opg-mock-onelogin")}))

	if err := run(logger); err != nil {
		logger.Error("run error", slog.Any("err", err.Error()))
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	templates, err := template.ParseFiles("web/templates/authorize.gohtml")
	if err != nil {
		return err
	}

	jwt.MarshalSingleStringAsArray = false

	mux := http.NewServeMux()
	handle := func(path string, h Handler) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if err := h(w, r); err != nil {
				logger.Error(r.Method+" "+r.URL.Path, slog.Any("err", err.Error()))
				http.Error(w, "there was a problem", http.StatusInternalServerError)
				return
			}

			logger.Info(r.Method + " " + r.URL.Path)
		})
	}

	config := OpenIdConfig{
		Issuer:                publicURL,
		AuthorizationEndpoint: publicURL + "/authorize",
		TokenEndpoint:         internalURL + "/token",
		UserinfoEndpoint:      internalURL + "/userinfo",
		JwksURI:               internalURL + "/.well-known/jwks",
		EndSessionEndpoint:    publicURL + "/logout",
	}

	handle("/.well-known/openid-configuration", openIDConfig(config))
	handle("/.well-known/jwks", jwks(tokenSigningKid, tokenSigningKey.PublicKey))
	handle("/.well-known/did.json", did(controllerID, identityKID, privateKey.PublicKey))
	handle("/authorize", authorize(templates))
	handle("/token", token(tokenSigningKid, clientID, config.Issuer))
	handle("/userinfo", userInfo())
	handle("/logout", logout())

	mux.Handle("/static/", http.StripPrefix("/static", http.FileServer(http.Dir("web/static/"))))

	logger.Info("started", slog.String("port", port))
	return http.ListenAndServe(":"+port, mux)
}

func userDetails(form url.Values) (user, CredentialAddress) {
	address := CredentialAddress{
		UPRN:                     100071428503,
		BuildingNumber:           "1",
		StreetName:               "RICHMOND PLACE",
		DependentAddressLocality: "KINGS HEATH",
		AddressLocality:          "BIRMINGHAM",
		PostalCode:               "B14 7ED",
		AddressCountry:           "GB",
		ValidFrom:                "2021-01-01",
	}

	switch form.Get("user") {
	case "donor":
		return user{"Sam", "Smith", "2000-01-02"}, address
	case "certificate-provider":
		address.BuildingNumber = "2"
		return user{"Charlie", "Cooper", "1990-01-02"}, address
	case "voucher":
		return user{"Vivian", "Vaughn", "1995-01-02"}, address
	case "custom":
		user := user{form.Get("first-names"), form.Get("last-name"), fmt.Sprintf("%s-%s-%s", form.Get("year"), zeroPad(form.Get("month")), zeroPad(form.Get("day")))}

		address := CredentialAddress{
			UPRN:                     123,
			BuildingNumber:           form.Get("building-number"),
			StreetName:               form.Get("street-name"),
			DependentAddressLocality: form.Get("line-2"),
			AddressLocality:          form.Get("town"),
			PostalCode:               form.Get("post-code"),
			AddressCountry:           "GB",
			ValidFrom:                "2021-01-01",
		}

		return user, address
	default:
		return user{}, CredentialAddress{}
	}
}

func zeroPad(s string) string {
	if len(s) == 1 {
		return "0" + s
	}

	return s
}

// Get the key from environment, if not set or empty returns def.
func envGet(key, def string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return def
}
