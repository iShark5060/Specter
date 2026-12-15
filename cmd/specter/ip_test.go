package main

import "testing"

func TestOctets(t *testing.T) {
	if cleanOctet("10") != "10" || cleanOctet("255") != "255" || cleanOctet("256") != "25" || cleanOctet("999") != "99" {
		t.Fatalf("clean %q %q %q %q", cleanOctet("10"), cleanOctet("255"), cleanOctet("256"), cleanOctet("999"))
	}
	if cleanOctet("a1b2") != "12" || cleanOctet("") != "" {
		t.Fatal(cleanOctet("a1b2"))
	}
	got := splitIP("10.50.60.0")
	if got != [4]string{"10", "50", "60", "0"} {
		t.Fatal(got)
	}
	if joinIP(got) != "10.50.60.0" {
		t.Fatal(joinIP(got))
	}
	if joinIP([4]string{"010", "001", "000", "255"}) != "10.1.0.255" {
		t.Fatal(joinIP([4]string{"010", "001", "000", "255"}))
	}
	if joinIP([4]string{"10", "", "1", "1"}) != "" {
		t.Fatal("incomplete")
	}
}
