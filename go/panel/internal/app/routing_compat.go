package app

import "easy-ha-proxy/panel/internal/router"

type Router = router.Router
type MatchResult = router.MatchResult
type QueryValue = router.QueryValue

func NewRouter(routes []router.Route) *Router { return router.NewRouter(routes) }
func quotePath(path string) string            { return router.QuotePath(path) }
