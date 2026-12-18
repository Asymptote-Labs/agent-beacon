package hookcmd

// GrokManagedHooksPath is empty on Windows: Grok Build CLI has no root-owned /etc/grok system
// configuration layer on Windows.
func GrokManagedHooksPath() string { return "" }
