package oci

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
)

var registryTransport = &http.Transport{
	Proxy:                  http.ProxyFromEnvironment,
	DialContext:            (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	TLSHandshakeTimeout:    5 * time.Second,
	ResponseHeaderTimeout:  10 * time.Second,
	MaxResponseHeaderBytes: 64 << 10,
	MaxIdleConns:           16,
	IdleConnTimeout:        30 * time.Second,
	DisableCompression:     true,
}

// Pull reads an anonymous OCI Distribution repository via HTTPS. The selected
// host serves every request. Registry authentication and redirects are excluded
// from this profile. TLS uses system roots, including with an HTTPS proxy.
func Pull(ctx context.Context, repository, digest string) (Bundle, error) {
	return pull(ctx, repository, digest, registryTransport)
}

func pull(ctx context.Context, repository, digest string, transport http.RoundTripper) (Bundle, error) {
	if ctx == nil || !sha256Digest.MatchString(digest) {
		return Bundle{}, invalid("context and canonical sha256 manifest digest are required")
	}
	repo, err := location.Parse(repository)
	if err != nil {
		return Bundle{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	client := &http.Client{
		Transport:     transport,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := repo.Origin + "/v2/" + repo.Path
	wrapper, err := registryGet(ctx, client, base+"/manifests/"+digest, digest, ManifestMediaType, maxManifestBytes, -1)
	if err != nil {
		return Bundle{}, err
	}
	bundle, err := readBundle(digest, wrapper, func(desc descriptor) ([]byte, error) {
		return registryGet(ctx, client, base+"/blobs/"+desc.digest, desc.digest, "*/*", desc.size, desc.size)
	})
	if ctx.Err() != nil {
		return Bundle{}, registryCanceled(ctx)
	}
	return bundle, err
}

func registryCanceled(ctx context.Context) error {
	cause := context.Cause(ctx)
	if !errors.Is(cause, ctx.Err()) {
		cause = errors.Join(ctx.Err(), cause)
	}
	return fmt.Errorf("%w: %w", &domain.Error{Code: domain.CodeUnavailable, Message: "registry request canceled or expired"}, cause)
}

func registryGet(ctx context.Context, client *http.Client, url, digest, accept string, limit, exact int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, invalid("invalid registry request")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, registryCanceled(ctx)
		}
		return nil, &domain.Error{Code: domain.CodeUnavailable, Message: "registry HTTPS request failed"}
	}
	defer resp.Body.Close()
	if ctx.Err() != nil {
		return nil, registryCanceled(ctx)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, integrity("pinned content absent from repository")
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, &domain.Error{Code: domain.CodePermissionDenied, Message: "anonymous registry read denied"}
	default:
		return nil, &domain.Error{Code: domain.CodeUnavailable, Message: fmt.Sprintf("registry returned HTTP %d", resp.StatusCode)}
	}
	if enc := resp.Header.Values("Content-Encoding"); len(enc) > 0 && (len(enc) != 1 || enc[0] != "identity") {
		return nil, invalid("unexpected registry content encoding")
	}
	if hashes := resp.Header.Values("Docker-Content-Digest"); len(hashes) > 0 && (len(hashes) != 1 || hashes[0] != digest) {
		return nil, integrity("registry response digest header mismatch")
	}
	if accept == ManifestMediaType {
		values := resp.Header.Values("Content-Type")
		mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if len(values) != 1 || err != nil || mediaType != ManifestMediaType {
			return nil, invalid("unexpected registry manifest media type")
		}
	}
	if exact >= 0 && resp.ContentLength >= 0 && resp.ContentLength != exact {
		return nil, integrity("registry descriptor size mismatch")
	}
	if resp.ContentLength > limit {
		return nil, invalid("registry response exceeds size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if ctx.Err() != nil {
		return nil, registryCanceled(ctx)
	}
	if err != nil {
		return nil, integrity("registry content incomplete or unreadable")
	}
	if int64(len(raw)) > limit {
		if exact >= 0 {
			return nil, integrity("registry descriptor size mismatch")
		}
		return nil, invalid("registry response exceeds size limit")
	}
	return raw, nil
}
