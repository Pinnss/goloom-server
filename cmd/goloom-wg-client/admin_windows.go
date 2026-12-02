package main

import "os"

// isAdmin reports whether the process can edit the route table.
//
// Opening a raw physical drive is the cheapest reliable elevation probe on
// Windows: it needs access a non-elevated token simply does not have, and
// unlike the token APIs it costs no extra dependency.
func isAdmin() bool {
	_, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	return err == nil
}
