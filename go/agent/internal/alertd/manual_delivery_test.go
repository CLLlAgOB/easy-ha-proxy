package alertd

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestManualDeliverySingleFlightAndCooldown(t *testing.T) {
	e := &Engine{}
	finish, err := e.beginManualDelivery()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.beginManualDelivery(); !errors.Is(err, ErrBusy) {
		t.Fatalf("parallel delivery returned %v", err)
	}
	finish()
	if _, err := e.beginManualDelivery(); !errors.Is(err, ErrBusy) {
		t.Fatalf("delivery during the cooldown returned %v", err)
	}
}

func TestWebhookLookupErrorsDoNotExposeResolverDetails(t *testing.T) {
	channel := &WebhookChannel{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("private resolver detail")
	}}
	cfg := Config{WebhookURL: "https://hooks.example.test/endpoint"}
	if ok, msg := channel.Post(t.Context(), cfg, nil); ok || msg != "the webhook host does not resolve" {
		t.Fatalf("unexpected delivery result: %v, %q", ok, msg)
	}
}
