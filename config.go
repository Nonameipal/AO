package auth

import (
	"errors"
	"os"
	"strings"
)

const (
	DefaultIssuer   = "auth-service"
	DefaultAudience = "internal"
)

type Config struct {
	JWKSURL  string 
	Issuer   string
	Audience string
}

func ConfigFromEnv() (Config, error) {
	cfg := Config{
		JWKSURL:  strings.TrimSpace(os.Getenv("AUTH_JWKS_URL")),
		Issuer:   envOrDefault("AUTH_ISSUER", DefaultIssuer),
		Audience: envOrDefault("AUTH_AUDIENCE", DefaultAudience),
	}
	if cfg.JWKSURL == "" {
		return Config{}, errors.New("AUTH_JWKS_URL is empty")
	}
	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
