package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	jwksRefreshInterval    = 5 * time.Minute  
	jwksMinRefreshInterval = 30 * time.Second 
	jwksRetryInterval      = 5 * time.Second  
	jwksRequestTimeout     = 5 * time.Second
)

var (
	ErrKeysUnavailable = errors.New("ключи проверки токена ещё не загружены")
	ErrUnknownKey      = errors.New("неизвестный ключ подписи")
)

type KeySource interface {
	PublicKey(kid string) (*rsa.PublicKey, error)
}


type jwksCache struct {
	url    string
	client *http.Client

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	lastFetch time.Time

	refreshMu sync.Mutex 
}

func newJWKSCache(url string) *jwksCache {
	return &jwksCache{
		url:    url,
		client: &http.Client{Timeout: jwksRequestTimeout},
	}
}

func (c *jwksCache) PublicKey(kid string) (*rsa.PublicKey, error) {
	if key, loaded := c.lookup(kid); key != nil {
		return key, nil
	} else if !loaded {
		return nil, ErrKeysUnavailable
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if key, _ := c.lookup(kid); key != nil {
		return key, nil 
	}
	if time.Since(c.lastFetchTime()) >= jwksMinRefreshInterval {
		_ = c.fetch(context.Background())
	}
	if key, _ := c.lookup(kid); key != nil {
		return key, nil
	}
	return nil, ErrUnknownKey
}

func (c *jwksCache) run(ctx context.Context) {
	for {
		c.refreshMu.Lock()
		err := c.fetch(ctx)
		c.refreshMu.Unlock()

		wait := jwksRefreshInterval
		if err != nil && !c.loaded() {
			wait = jwksRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (c *jwksCache) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, jwksRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch jwks: status %d", resp.StatusCode)
	}

	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("decode jwks: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		key, err := parseRSAKey(k.N, k.E)
		if err != nil {
			return fmt.Errorf("jwks key %q: %w", k.Kid, err)
		}
		keys[k.Kid] = key
	}
	if len(keys) == 0 {
		return errors.New("jwks has no RSA keys")
	}

	c.mu.Lock()
	c.keys = keys
	c.lastFetch = time.Now()
	c.mu.Unlock()
	return nil
}

func (c *jwksCache) lookup(kid string) (*rsa.PublicKey, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keys[kid], c.keys != nil
}

func (c *jwksCache) loaded() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keys != nil
}

func (c *jwksCache) lastFetchTime() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastFetch
}

func parseRSAKey(n, e string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil {
		return nil, fmt.Errorf("decode n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(e)
	if err != nil {
		return nil, fmt.Errorf("decode e: %w", err)
	}
	exponent := new(big.Int).SetBytes(eBytes)
	if !exponent.IsInt64() || exponent.Int64() < 3 {
		return nil, errors.New("invalid exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(exponent.Int64())}, nil
}
