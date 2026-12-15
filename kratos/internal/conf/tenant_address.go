package conf

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	SingleAddressMode    = "single"
	SubdomainAddressMode = "subdomain"
)

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

var tenantSlug = regexp.MustCompile("^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")

// TenantAddresses is the canonical public address space for a deployment.
type TenantAddresses struct {
	mode      string
	authority string
	scheme    string
}

func NewTenantAddresses(mode, domain string, plainHTTP bool) (TenantAddresses, error) {
	if mode == "" {
		mode = SingleAddressMode
	}
	if domain == "" && mode == SingleAddressMode {
		domain = "localhost"
	}
	authority, ok := normalizeAuthority(domain)
	if !ok {
		return TenantAddresses{}, errors.New("ONES_PRIMARY_DOMAIN must be a host with an optional port")
	}
	switch mode {
	case SingleAddressMode:
	case SubdomainAddressMode:
		if plainHTTP || strings.Contains(authority, ":") || !strings.Contains(authority, ".") {
			return TenantAddresses{}, errors.New("subdomain mode requires a DNS primary domain and HTTPS")
		}
		if _, err := netip.ParseAddr(authority); err == nil {
			return TenantAddresses{}, errors.New("subdomain mode requires a DNS primary domain")
		}
	default:
		return TenantAddresses{}, errors.New("ONES_TENANT_ADDRESS_MODE must be single or subdomain")
	}
	scheme := "https"
	if plainHTTP {
		scheme = "http"
	}
	return TenantAddresses{mode: mode, authority: authority, scheme: scheme}, nil
}

func normalizeAuthority(raw string) (string, bool) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "/\\?#@,%") {
		return "", false
	}
	parsed, err := url.Parse("https://" + raw)
	if err != nil || parsed.Host != raw || parsed.Hostname() == "" {
		return "", false
	}
	hostname := strings.ToLower(parsed.Hostname())
	if address, err := netip.ParseAddr(hostname); err == nil {
		if address.Is6() && !strings.HasPrefix(raw, "[") {
			return "", false
		}
	} else {
		if len(hostname) > 253 {
			return "", false
		}
		for label := range strings.SplitSeq(hostname, ".") {
			if !dnsLabel.MatchString(label) {
				return "", false
			}
		}
	}
	port := parsed.Port()
	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
			return "", false
		}
	}
	if strings.HasSuffix(raw, ":") {
		return "", false
	}
	return strings.ToLower(raw), true
}

func ValidTenantSlug(slug string) bool {
	switch slug {
	case "account", "api", "www", "admin":
		return false
	}
	return tenantSlug.MatchString(slug)
}

func (a TenantAddresses) Single() bool { return a.mode == SingleAddressMode }

// Match classifies only canonical account or tenant authorities.
func (a TenantAddresses) Match(host string) (slug string, account, valid bool) {
	host, ok := normalizeAuthority(host)
	if !ok || a.authority == "" {
		return "", false, false
	}
	if a.Single() {
		return "", host == a.authority, host == a.authority
	}
	label, ok := strings.CutSuffix(host, "."+a.authority)
	if !ok {
		return "", false, false
	}
	if label == "account" {
		return "", true, true
	}
	return label, false, ValidTenantSlug(label)
}

func (a TenantAddresses) AccountOrigin() string {
	if a.authority == "" {
		return ""
	}
	if a.Single() {
		return a.scheme + "://" + a.authority
	}
	return a.scheme + "://account." + a.authority
}

// PasswordSetupURL keeps the secret in the browser fragment.
func PasswordSetupURL(origin string, personal bool, token string) string {
	path := "/"
	if personal {
		path = "/open/v1/account"
	}
	return origin + path + "#" + url.Values{"password-setup": {token}}.Encode()
}

// OrganizationOrigin produces the canonical origin for links belonging to slug.
func (a TenantAddresses) OrganizationOrigin(slug string) (string, error) {
	if a.authority == "" || !ValidTenantSlug(slug) {
		return "", errors.New("invalid organization address")
	}
	if a.Single() {
		return a.AccountOrigin(), nil
	}
	authority := slug + "." + a.authority
	if _, ok := normalizeAuthority(authority); !ok {
		return "", errors.New("organization authority is too long")
	}
	return a.scheme + "://" + authority, nil
}
