package httpserver

import (
	"bufio"
	_ "embed"
	"strings"
)

//go:embed routes.tsv
var routeManifest string

//go:embed upstream-providers.json
var upstreamProvidersJSON []byte

//go:embed enterprise-auth.json
var enterpriseAuthJSON []byte

//go:embed request-routes-current.json
var requestRoutesCurrentJSON []byte

type Route struct {
	Method string
	Path   string
}

func Routes() []Route {
	scanner := bufio.NewScanner(strings.NewReader(routeManifest))
	routes := make([]Route, 0, 268)
	for scanner.Scan() {
		method, path, ok := strings.Cut(scanner.Text(), "\t")
		if ok && method != "" && path != "" {
			routes = append(routes, Route{Method: method, Path: path})
		}
	}
	return routes
}
