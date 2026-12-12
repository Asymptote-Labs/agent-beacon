package pricing

import (
	"math"
	"testing"
)

func TestCacheHitSavings(t *testing.T) {
	base := RateSet{Input: 2_000_000, CacheRead: 1_500_000}
	banded := Rates{RateSet: base, Bands: []Band{{AboveTokens: 100, RateSet: RateSet{Input: 2_000_000, CacheRead: 200_000}}}}
	for _, tt := range []struct {
		name    string
		rates   Rates
		tokens  Tokens
		request bool
		want    Microdollars
		ok      bool
	}{
		{"rounds delta once at half microdollar", Rates{RateSet: base}, Tokens{Input: 1}, false, 1, true},
		{"exactly at threshold uses base rates", banded, Tokens{Input: 80, CacheRead: 10, CacheCreation: 10}, true, 40, true},
		{"cache writes and reads stay in prompt size", banded, Tokens{Input: 80, CacheRead: 10, CacheCreation: 11}, true, 144, true},
		{"unknown band in aggregate", banded, Tokens{Input: 80}, false, 0, false},
		{"missing cache rate", Rates{RateSet: RateSet{Input: 1}}, Tokens{Input: 1}, true, 0, false},
		{"max difference fits", Rates{RateSet: RateSet{Input: 2_000_000, CacheRead: 1_000_000}}, Tokens{Input: math.MaxInt64}, true, math.MaxInt64, true},
		{"microdollar overflow", Rates{RateSet: RateSet{Input: 2_000_001, CacheRead: 1_000_000}}, Tokens{Input: math.MaxInt64}, true, 0, false},
		{"128 bit quotient overflow", Rates{RateSet: RateSet{Input: math.MaxInt64, CacheRead: 1}}, Tokens{Input: math.MaxInt64}, true, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := CacheHitSavings(tt.rates, tt.tokens, tt.request)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("got (%d, %t), want (%d, %t)", got, ok, tt.want, tt.ok)
			}
		})
	}
}
