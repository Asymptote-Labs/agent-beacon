package proxy

import (
	"context"
	"math"
	"testing"
)

func TestHoldReservationNeverOverflows(t *testing.T) {
	limit := int64(DefaultHeldBodyBudgetPerAccount)
	for _, c := range []struct{ length, want int64 }{
		{-1, maxHold},
		{0, 1},
		{100, 101},
		{MaxHeldBody - 1, MaxHeldBody},
		{MaxHeldBody, maxHold},
		{math.MaxInt64, maxHold},
		{math.MaxInt64 - 1, maxHold},
	} {
		if got := holdReservation(c.length, limit); got != c.want {
			t.Errorf("holdReservation(%d) = %d, want %d", c.length, got, c.want)
		}
	}
	if got := holdReservation(math.MaxInt64, 10); got != 10 {
		t.Errorf("a reservation past the limit = %d, want the limit", got)
	}
}

func TestBudgetRefusesAmountsThatAreNotPositive(t *testing.T) {
	b := newHeldBudget(100, 50)
	for _, n := range []int64{0, -1, math.MinInt64} {
		if b.take(context.Background(), "501", n, 0) {
			t.Fatalf("take(%d) succeeded", n)
		}
		b.give("501", n)
	}
	if !b.take(context.Background(), "501", 50, 0) || b.take(context.Background(), "501", 1, 0) {
		t.Fatalf("the budget moved: used %d, account %d", b.used, b.account["501"])
	}
}
